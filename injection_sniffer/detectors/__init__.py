"""Pluggable detectors. Each one inspects a :class:`~injection_sniffer.models.Part`."""

from typing import List

from .base import Detector
from .encoded import EncodedPayloadDetector
from .html import HiddenHtmlDetector
from .links import ExfilLinkDetector
from .phrases import InstructionPhraseDetector
from .unicode import BidiDetector, InvisibleCharDetector


def default_detectors() -> List[Detector]:
    """Return a fresh list of the built-in detectors, in reporting order."""
    return [
        InvisibleCharDetector(),
        BidiDetector(),
        HiddenHtmlDetector(),
        InstructionPhraseDetector(),
        EncodedPayloadDetector(),
        ExfilLinkDetector(),
    ]


__all__ = [
    "Detector",
    "BidiDetector",
    "EncodedPayloadDetector",
    "ExfilLinkDetector",
    "HiddenHtmlDetector",
    "InstructionPhraseDetector",
    "InvisibleCharDetector",
    "default_detectors",
]
