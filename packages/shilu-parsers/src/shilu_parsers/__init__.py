"""Cross-platform document parsers. Load optional engines only on first use."""

from importlib import import_module

_EXPORTS = {
    "ocr": "AppleVisionOcrBackend, CachedOcrBackend, CommandOcrBackend, NoopOcrBackend, OcrBackend, OcrCache",
    "pdf_parser": "PdfBlock, PdfParseResult, parse_pdf, to_jsonl, to_revision_records",
    "pptx_parser": "PptxBlock, PptxParseResult, parse_pptx",
    "visual_slot": "VisualEmbedder, VisualPageMatch, VisualPageSlot, WeMMHttpEmbedder, expand_adjacent_pages, format_page_label",
    "local_engines": "CommandASR, LoopbackWeMM, LocalEngineError",
    "derived": "DerivedIndex",
    "ingestion": "Anchor, Block, Receipt, ingest",
    "media": "Engines, LocalASR, Segment, keyframe, locate, open_png",
    "tables": "aggregate",
}
_MODULES = {name: module for module, names in _EXPORTS.items() for name in names.split(", ")}
__all__ = list(_MODULES)


def __getattr__(name):
    if name not in _MODULES:
        raise AttributeError(name)
    value = getattr(import_module("." + _MODULES[name], __name__), name)
    globals()[name] = value
    return value
