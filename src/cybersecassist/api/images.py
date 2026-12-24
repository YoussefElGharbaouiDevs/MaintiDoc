"""Contrôle et réécriture des captures : format vérifié, métadonnées (GPS, appareil) supprimées, taille bornée."""
import io

from PIL import Image, ImageOps

MAX_BYTES, MAX_PIXELS = 8 * 1024**2, 24_000_000


def clean_image(content):
    if len(content) > MAX_BYTES:
        raise ValueError("La capture dépasse 8 Mio.")
    try:
        with Image.open(io.BytesIO(content), formats=("PNG", "JPEG", "WEBP")) as opened:
            if opened.width * opened.height > MAX_PIXELS:
                raise ValueError("La capture dépasse 24 mégapixels.")
            image = ImageOps.exif_transpose(opened).convert("RGB")
    except (OSError, SyntaxError, EOFError, Image.DecompressionBombError) as exc:
        raise ValueError("Image illisible : utilisez un fichier PNG, JPEG ou WebP.") from exc
    image.thumbnail((1400, 1400))
    buffer = io.BytesIO()
    image.save(buffer, "JPEG", quality=88)
    return buffer.getvalue()
