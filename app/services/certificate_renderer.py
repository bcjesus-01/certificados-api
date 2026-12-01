"""Motor de renderização do certificado (ReportLab, A4 paisagem) 100% em RAM.

O desenho parte de um modelo gráfico (``app/assets/certificate/<modelo>/background.jpg``) que já traz
moldura, brasões, título e assinaturas dos orientadores. O renderizador escreve por cima apenas o
parágrafo com o nome e a carga horária, e o bloco de autenticidade (QR Code, código e endereço).

Segurança: todo texto vindo do usuário é normalizado para a codificação WinAnsi (acentos do português
preservados) e escapado antes de entrar em ``Paragraph``, o que impede injeção de marcação do
ReportLab (ex.: ``<img src="file:///...">``). Os arquivos de modelo e de fonte são apenas lidos do
pacote da aplicação (somente leitura); nada é gravado em disco.
"""

from __future__ import annotations

import asyncio
import io
import logging
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import uuid4
from xml.sax.saxutils import escape

from reportlab.lib.colors import Color, HexColor, white
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import Paragraph

from app.schemas.certificate import CertificateRenderData
from app.services.qr import build_validation_url, generate_qr_png

if TYPE_CHECKING:
    from app.core.config import Settings

logger = logging.getLogger(__name__)

PAGE_WIDTH, PAGE_HEIGHT = landscape(A4)

_ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_FONT = "NotoSans"
_MONO = "Courier"


class RenderError(Exception):
    """Falha ao renderizar o certificado."""


@dataclass(frozen=True, slots=True)
class CertificateBranding:
    """Metadados institucionais gravados nas propriedades do PDF."""

    institution_name: str = "Centro Acadêmico de Ciência da Computação (CACIC) - UESC"


@dataclass(frozen=True, slots=True)
class CertificateTemplate:
    """Modelo gráfico e geometria do texto. Medidas em pixels do arquivo de fundo (origem no topo)."""

    name: str
    background_file: str
    width_px: int
    height_px: int
    text_color: str
    muted_color: str
    # Parágrafo principal: ``{nome}`` e ``{horas}`` são os únicos campos variáveis.
    body_text: str
    body_left: float
    body_right: float
    body_top: float
    body_bottom: float
    body_font_px: float
    body_leading: float
    # Bloco de autenticidade (QR Code, endereço e código).
    qr_plate_left: float
    qr_plate_top: float
    qr_plate_size: float
    qr_size: float
    footer_text_left: float
    footer_text_right: float

    def x(self, px: float) -> float:
        return px * PAGE_WIDTH / self.width_px

    def y(self, px: float) -> float:
        """Converte uma coordenada vertical medida do topo (px) para a origem do PDF (embaixo)."""
        return PAGE_HEIGHT - px * PAGE_HEIGHT / self.height_px


# Modelo "Circuito das Profissões 2026": o texto do evento e as datas fazem parte do parágrafo.
CIRCUITO_2026 = CertificateTemplate(
    name="circuito-2026",
    background_file="certificate/circuito-2026/background.jpg",
    width_px=2000,
    height_px=1414,
    text_color="#002D69",
    muted_color="#3B5478",
    body_text=(
        "Certificamos que {nome} participou com êxito no stand de Ciência da Computação no evento "
        "Circuito das Profissões da UESC - 2026, entre as datas de 01/10/2026 e 02/10/2026, "
        "contabilizando {horas}."
    ),
    body_left=150,
    body_right=1850,
    body_top=556,
    body_bottom=860,
    body_font_px=54,
    body_leading=1.35,
    qr_plate_left=120,
    qr_plate_top=1054,
    qr_plate_size=262,
    qr_size=236,
    footer_text_left=410,
    footer_text_right=1660,
)

_TRANSLITERATION = str.maketrans(
    {"Ł": "L", "ł": "l", "Đ": "D", "đ": "d", "Ħ": "H", "ħ": "h", "ı": "i"}
)


def _pdf_safe(text: str) -> str:
    """Normaliza para WinAnsi (cp1252): mantém acentos, degrada o que a fonte não tem."""
    text = _CONTROL_RE.sub("", unicodedata.normalize("NFC", text).translate(_TRANSLITERATION))
    text = " ".join(text.split())
    result: list[str] = []
    for char in text:
        try:
            char.encode("cp1252")
            result.append(char)
        except UnicodeEncodeError:
            folded = unicodedata.normalize("NFKD", char).encode("ascii", "ignore").decode("ascii")
            if folded:
                result.append(folded)
            elif unicodedata.category(char) not in ("Cf", "Mn", "Me"):
                result.append("?")
    return "".join(result)


def _markup(text: str) -> str:
    return escape(_pdf_safe(text))


def _style(
    name: str,
    font: str,
    size: float,
    color: Color,
    *,
    align: int = TA_CENTER,
    leading_factor: float = 1.3,
    word_wrap: str | None = None,
) -> ParagraphStyle:
    return ParagraphStyle(
        name=name,
        fontName=font,
        fontSize=size,
        leading=size * leading_factor,
        textColor=color,
        alignment=align,
        wordWrap=word_wrap,
    )


def _fit_paragraph(
    markup: str,
    *,
    name: str,
    font: str,
    color: Color,
    width: float,
    max_height: float,
    start_size: float,
    min_size: float,
    align: int = TA_CENTER,
    leading_factor: float = 1.3,
    word_wrap: str | None = None,
) -> tuple[Paragraph, float]:
    """Reduz a fonte até o texto (com quebra de linha) caber em ``max_height``."""
    size = start_size
    while True:
        paragraph = Paragraph(
            markup,
            _style(name, font, size, color, align=align, leading_factor=leading_factor, word_wrap=word_wrap),
        )
        _, height = paragraph.wrap(width, 10_000)
        if height <= max_height:
            return paragraph, height
        if size - 0.5 < min_size:
            raise RenderError(f"Texto longo demais para o campo '{name}'")
        size -= 0.5


def _register_font(font_bytes: bytes) -> None:
    if _FONT not in pdfmetrics.getRegisteredFontNames():
        pdfmetrics.registerFont(TTFont(_FONT, io.BytesIO(font_bytes)))


class CertificateRenderer:
    """Desenha o certificado em A4 paisagem e devolve um ``BytesIO`` rebobinado."""

    def __init__(
        self,
        validation_base_url: str,
        branding: CertificateBranding | None = None,
        *,
        compress: bool = True,
        template: CertificateTemplate = CIRCUITO_2026,
    ) -> None:
        build_validation_url(validation_base_url, uuid4())  # falha rápida se a base for inválida
        self._base_url = validation_base_url
        self._branding = branding or CertificateBranding()
        self._compress = compress
        self._template = template
        self._ink = HexColor(template.text_color)
        self._muted = HexColor(template.muted_color)
        try:
            self._background = (_ASSETS_DIR / template.background_file).read_bytes()
            _register_font((_ASSETS_DIR / "fonts" / "NotoSans-Regular.ttf").read_bytes())
        except OSError as exc:
            raise RenderError("Arquivos do modelo de certificado não encontrados") from exc

    @classmethod
    def from_settings(
        cls, settings: "Settings | None" = None, branding: CertificateBranding | None = None
    ) -> "CertificateRenderer":
        from app.core.config import get_settings

        resolved = settings or get_settings()
        return cls(resolved.public_validation_base_url, branding)

    # ------------------------------------------------------------------
    # API pública
    # ------------------------------------------------------------------
    def verification_url(self, data: CertificateRenderData) -> str:
        return build_validation_url(self._base_url, data.cert_uuid)

    def render(self, data: CertificateRenderData) -> io.BytesIO:
        """Renderiza o PDF (1 página) em memória, com o cursor em 0."""
        url = self.verification_url(data)
        qr_png = generate_qr_png(url)
        buffer = io.BytesIO()
        try:
            self._draw(buffer, data, url, qr_png)
        except RenderError:
            raise
        except Exception as exc:  # noqa: BLE001 - encapsula erros internos do ReportLab
            logger.error("Falha ao renderizar certificado: %s", type(exc).__name__)
            raise RenderError("Falha ao renderizar o certificado") from exc
        buffer.seek(0)
        return buffer

    async def render_async(self, data: CertificateRenderData) -> io.BytesIO:
        """Versão assíncrona: executa o desenho (CPU) em uma thread."""
        return await asyncio.to_thread(self.render, data)

    # ------------------------------------------------------------------
    # Desenho
    # ------------------------------------------------------------------
    def _draw(
        self,
        buffer: io.BytesIO,
        data: CertificateRenderData,
        url: str,
        qr_png: io.BytesIO,
    ) -> None:
        canvas = Canvas(
            buffer,
            pagesize=landscape(A4),
            pageCompression=1 if self._compress else 0,
        )
        canvas.setTitle(f"Certificado - {_pdf_safe(data.recipient_name)}")
        canvas.setAuthor(_pdf_safe(self._branding.institution_name))
        canvas.setSubject(_pdf_safe(data.event_name)[:200])
        canvas.setCreator("certificados-api")
        canvas.setKeywords(f"certificado, {data.cert_uuid}")

        # Um ImageReader por renderização: o objeto guarda o cursor do arquivo e não é compartilhável
        # entre threads (render_async executa várias renderizações em paralelo).
        canvas.drawImage(
            ImageReader(io.BytesIO(self._background)), 0, 0, width=PAGE_WIDTH, height=PAGE_HEIGHT
        )
        self._draw_body(canvas, data)
        self._draw_authenticity(canvas, data, url, qr_png)

        canvas.showPage()
        canvas.save()

    def _draw_body(self, canvas: Canvas, data: CertificateRenderData) -> None:
        tpl = self._template
        width = tpl.x(tpl.body_right - tpl.body_left)
        max_height = tpl.x(tpl.body_bottom - tpl.body_top)
        # ``format`` não reinterpreta os valores inseridos: um nome com "{horas}" continua sendo texto.
        markup = tpl.body_text.format(nome=_markup(data.recipient_name), horas=_markup(data.workload_label))
        size = tpl.x(tpl.body_font_px)
        paragraph, height = _fit_paragraph(
            markup, name="body", font=_FONT, color=self._ink, width=width, max_height=max_height,
            start_size=size, min_size=size * 0.6, leading_factor=tpl.body_leading,
        )
        paragraph.wrapOn(canvas, width, height)
        paragraph.drawOn(canvas, tpl.x(tpl.body_left), tpl.y(tpl.body_top) - height)

    def _draw_authenticity(
        self,
        canvas: Canvas,
        data: CertificateRenderData,
        url: str,
        qr_png: io.BytesIO,
    ) -> None:
        tpl = self._template
        plate = tpl.x(tpl.qr_plate_size)
        plate_x = tpl.x(tpl.qr_plate_left)
        plate_y = tpl.y(tpl.qr_plate_top) - plate

        # Placa branca: garante o contraste do QR Code sobre o fundo com degradê.
        canvas.setFillColor(white)
        canvas.setStrokeColor(HexColor("#C9D3E0"))
        canvas.setLineWidth(0.8)
        canvas.roundRect(plate_x, plate_y, plate, plate, 4, stroke=1, fill=1)
        qr_size = tpl.x(tpl.qr_size)
        qr_png.seek(0)
        canvas.drawImage(
            ImageReader(qr_png), plate_x + (plate - qr_size) / 2, plate_y + (plate - qr_size) / 2,
            width=qr_size, height=qr_size, preserveAspectRatio=True,
        )

        text_x = tpl.x(tpl.footer_text_left)
        text_w = tpl.x(tpl.footer_text_right - tpl.footer_text_left)
        gap = 4.0

        heading, heading_h = _fit_paragraph(
            "Verifique a autenticidade deste certificado", name="f-head", font=_FONT, color=self._ink,
            width=text_w, max_height=18, start_size=12, min_size=10, align=TA_LEFT,
        )
        hint, hint_h = _fit_paragraph(
            "Leia o QR Code ou acesse o endereço abaixo. O portal confirma se o certificado existe, "
            "de quem é e se continua válido, e também confere a assinatura digital do PDF.",
            name="f-hint", font=_FONT, color=self._muted, width=text_w, max_height=30,
            start_size=8.5, min_size=7, align=TA_LEFT, leading_factor=1.3,
        )
        link, link_h = _fit_paragraph(
            f'<font name="{_MONO}">{escape(url)}</font>', name="f-url", font=_FONT, color=self._ink,
            width=text_w, max_height=24, start_size=8.5, min_size=6, align=TA_LEFT, word_wrap="CJK",
        )
        code, code_h = _fit_paragraph(
            f'Código: <font name="{_MONO}">{data.cert_uuid}</font>', name="f-code", font=_FONT,
            color=self._ink, width=text_w, max_height=14, start_size=8.5, min_size=6.5, align=TA_LEFT,
        )
        note, note_h = _fit_paragraph(
            escape(_pdf_safe(f"Documento assinado digitalmente (PAdES). Emitido em {data.issued_at_label}.")),
            name="f-note", font=_FONT, color=self._muted, width=text_w, max_height=14,
            start_size=8, min_size=6.5, align=TA_LEFT,
        )

        blocks = [(heading, heading_h), (hint, hint_h), (link, link_h), (code, code_h), (note, note_h)]
        total = sum(height for _, height in blocks) + gap * (len(blocks) - 1)
        y = plate_y + (plate + total) / 2  # centraliza o bloco de texto na altura da placa
        for paragraph, height in blocks:
            y -= height
            paragraph.wrapOn(canvas, text_w, height)
            paragraph.drawOn(canvas, text_x, y)
            y -= gap
