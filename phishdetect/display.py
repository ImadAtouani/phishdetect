"""Affichage sûr d'un texte venu d'une URL."""


def safe(text: str) -> str:
    """Neutralise les caractères invisibles ou de contrôle : séquences d'échappement du terminal,
    inversion du sens d'écriture (U+202E), qui pourraient maquiller l'affichage d'une URL."""
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text)
