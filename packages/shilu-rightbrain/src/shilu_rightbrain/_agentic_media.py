"""Bounded PDF page and region delivery for read-first requests."""

from hashlib import sha256

from .packetizer import _frame_data

PNG = b"\x89PNG\r\n\x1a\n"
MAX_IMAGES = 16
MAX_BYTES = 24 << 20


def _size(png):
    if type(png) is not bytes or not png.startswith(PNG) or len(png) <= len(PNG):
        raise ValueError("expected PNG bytes")
    return len(png)


def _info(png, **fields):
    return dict(fields, bytes=len(png), sha256=sha256(png).hexdigest())


class Media:
    def __init__(self, pdf, render, page_count, images):
        if type(page_count) is not int or not 0 <= page_count <= 1_000_000:
            raise ValueError("invalid page count")
        if page_count:
            if type(pdf) is not bytes or not pdf or not callable(render):
                raise ValueError("PDF bytes and renderer required")
        elif pdf is not None:
            raise ValueError("page count required")
        if type(images) is not tuple or len(images) > MAX_IMAGES:
            raise ValueError("invalid seed images")
        self.size = sum(map(_size, images))
        if self.size > MAX_BYTES:
            raise ValueError("seed images exceed budget")
        self.pdf, self.render, self.count = pdf, render, page_count
        self.images = list(images)
        self.info = [_info(png, op="initial", image=i) for i, png in enumerate(images, 1)]
        self.pages = []

    def add(self, action, room):
        page = action["page"]
        box = action.get("box")
        args = (tuple(box),) if box else ()
        dpi = 220 if box else 110
        number = len(self.images) + 1
        label = _frame_data(
            f"image {number}: physical page {page}" + (f" detail {box}" if box else "")
        )
        if number > MAX_IMAGES or len(label.encode()) + 1 > room:
            return ""
        png = self.render(self.pdf, page, *args, dpi=dpi)
        if self.size + _size(png) > MAX_BYTES:
            return ""
        self.size += len(png)
        self.images.append(png)
        self.info.append(_info(png, **action, dpi=dpi, image=number))
        if page not in self.pages:
            self.pages.append(page)
        return label
