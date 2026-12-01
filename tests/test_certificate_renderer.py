"""Testes do renderizador de certificados baseado em template (sem disco, sem rede)."""

from __future__ import annotations

import asyncio
import io
import re
from decimal import Decimal

import pytest

pytest.importorskip("qrcode")
pytest.importorskip("pydantic")

from app.schemas.certificate import CertificateRenderData  # noqa: E402
from app.services.certificate_renderer import CertificateRenderer  # noqa: E402

BASE_URL = "https://portal.example.org/validar"
EVENT = "Circuito das Profissões - Stand de Ciência da Computação"
MAX_UPLOAD_BYTES = 1_000_000


def _data(name: str, hours: str = "60") -> CertificateRenderData:
    return CertificateRenderData(
        recipient_name=name,
        event_name=EVENT,
        role="Voluntário",
        workload_hours=Decimal(hours),
        event_date="01/10/2026 e 02/10/2026",
    )


def _page_count(raw: bytes) -> int:
    return len(re.findall(rb"/Type\s*/Page(?![A-Za-z])", raw))


@pytest.fixture(scope="module")
def renderer() -> CertificateRenderer:
    return CertificateRenderer(BASE_URL)


def test_render_basico_uma_pagina_a4_paisagem(renderer: CertificateRenderer) -> None:
    pdf = renderer.render(_data("Bruno Cardoso de Jesus"))
    raw = pdf.getvalue()
    assert raw.startswith(b"%PDF-")
    assert pdf.tell() == 0 and not pdf.closed
    assert _page_count(raw) == 1
    match = re.search(rb"/MediaBox\s*\[\s*([\d.\-]+)\s+([\d.\-]+)\s+([\d.\-]+)\s+([\d.\-]+)\s*\]", raw)
    assert match is not None
    x0, y0, x1, y1 = (float(g) for g in match.groups())
    assert abs((x1 - x0) - 841.89) < 1 and abs((y1 - y0) - 595.28) < 1


def test_pdf_fica_bem_abaixo_do_limite_de_validacao(renderer: CertificateRenderer) -> None:
    raw = renderer.render(_data("Isabella Secchin de Sousa Vaz Sampaio Ribeiro")).getvalue()
    assert len(raw) < MAX_UPLOAD_BYTES * 0.6


def test_fundo_jpeg_e_fonte_truetype_embutidos() -> None:
    raw = CertificateRenderer(BASE_URL, compress=False).render(_data("João Conceição Júnior")).getvalue()
    assert b"/DCTDecode" in raw
    assert b"/FontFile2" in raw


def test_nome_no_limite_cabe_em_uma_pagina(renderer: CertificateRenderer) -> None:
    name = ("Maria Aparecida dos Santos Albuquerque Cavalcanti de Oliveira " * 4)[:200]
    assert _page_count(renderer.render(_data(name, "7.5")).getvalue()) == 1


def test_marcacao_hostil_nao_quebra_o_render(renderer: CertificateRenderer) -> None:
    hostile = _data("<b>Ana</b> <font size=500>X</font> &amp; <img src='x'/>")
    assert _page_count(renderer.render(hostile).getvalue()) == 1


def test_render_async_concorrente(renderer: CertificateRenderer) -> None:
    async def run() -> list[io.BytesIO]:
        jobs = [renderer.render_async(_data(f"Participante Número {i}", "6")) for i in range(8)]
        return list(await asyncio.gather(*jobs))

    results = asyncio.run(run())
    assert len(results) == 8
    assert all(r.getvalue().startswith(b"%PDF-") and _page_count(r.getvalue()) == 1 for r in results)
