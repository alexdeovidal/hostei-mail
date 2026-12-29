"""Exact supplied HBox AI vector assets, no network, no dynamic logo URL."""
import base64
import hashlib
from pathlib import Path

NAME="HBox AI Admin"
TAGLINE="A caixa de entrada inteligente."
ROOT=Path(__file__).resolve().parent/"brand"
if not ROOT.is_dir():
    ROOT=Path(__file__).resolve().parents[2]/"public/branding/hboxai"

def _exact(path,expected):
    data=(ROOT/path).read_bytes()
    if hashlib.sha256(data).hexdigest()!=expected:
        raise ValueError("Invalid pinned HBox AI brand asset")
    return data

def logo_dark():
    return _exact("SVG/HBoxAI-Logo-Escuro.svg","c4b8af35d7e486ba40bbbea65de25599dca4c8f19143cd0f9f2682d7c31fc07d").decode("utf-8")

def favicon_link():
    raw=_exact("Web/favicon.svg","fe4a3c53f9a0c23d6de1ad950f7920e9e3e69277b9c29f78cfe5c4b680ef9616")
    return '<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,'+base64.b64encode(raw).decode("ascii")+'">'
