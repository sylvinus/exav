"""One page, "Hello World" and a grey rectangle, encrypted with RC4 (revisions 2
and 3) under the user password "pw" and an EMPTY owner password. qpdf and
reportlab give a file whose owner password is empty the user's instead, so the
empty one is passed as a bytes object that reportlab does not take for empty:
its `computeO` then runs ISO 32000-1 algorithm 3 over an empty owner password.
`qpdf --show-encryption --password= FILE` says the empty password is the owner
password and `User password = pw`.

    python3 make_empty_owner.py DIR      # needs reportlab (4.3.1 wrote them)

writes DIR/page_empty_owner_rc4_40.pdf and DIR/page_empty_owner_rc4_128.pdf.
"""

import sys

from reportlab.lib import pdfencrypt
from reportlab.pdfgen import canvas


class Empty(bytes):
    """An empty owner password that `not password` does not find empty."""

    def __bool__(self):
        return True


def write(path, strength):
    encrypt = pdfencrypt.StandardEncryption(
        "pw", ownerPassword=Empty(), strength=strength
    )
    page = canvas.Canvas(path, encrypt=encrypt, invariant=1, pageCompression=0)
    page.setFont("Helvetica", 12)
    page.drawString(72, 700, "Hello World")
    page.setFillGray(0.5)
    page.rect(72, 650, 100, 20, stroke=0, fill=1)
    page.showPage()
    page.save()


for bits in (40, 128):
    write(f"{sys.argv[1]}/page_empty_owner_rc4_{bits}.pdf", bits)
