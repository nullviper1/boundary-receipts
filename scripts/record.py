"""Capture the actual local report and a clearly labeled incomplete log export."""

import io
from pathlib import Path

import imageio_ffmpeg as ffmpeg
from PIL import Image
from playwright.sync_api import sync_playwright

from engine.report import html
from engine.verify import assess
from scripts.evaluate import sample, variant


def capture(page):
    for seconds, action in [
        (4, None),
        (4, "Source provenance"),
        (3, "Source provenance"),
        (4, "Field projection"),
    ]:
        if action:
            page.get_by_text(action, exact=False).first.click()
        yield seconds, page.screenshot()


def main():
    dest = Path("reports/recording")
    dest.mkdir(parents=True, exist_ok=True)
    b, t = sample()
    for key, pair in [("review", (b, t)), ("hold", variant(b, t, "drop_snapshot", 0))]:
        (dest / f"{key}.html").write_text(html(assess(*pair)), encoding="utf8")
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome", headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 1152}, reduced_motion="reduce")
        page.route("https://**", lambda route: route.abort())
        stream = ffmpeg.write_frames(
            str(dest / "boundary-receipts.mp4"),
            (1440, 1152),
            fps=5,
            codec="libx264",
            quality=8,
            output_params=["-movflags", "+faststart", "-threads", "2"],
        )
        stream.send(None)
        try:
            for name in ("review", "hold"):
                page.goto((dest / (name + ".html")).resolve().as_uri())
                if page.locator("details").count() != 8:
                    raise ValueError("incomplete report")
                page.screenshot(path=f"docs/{name}.png", full_page=True)
                for seconds, frame in capture(page):
                    pixels = Image.open(io.BytesIO(frame)).convert("RGB").tobytes()
                    for _ in range(5 * seconds):
                        stream.send(pixels)
                    if name == "hold" and page.locator("details[open]").count():
                        break
            page.set_viewport_size({"width": 375, "height": 800})
            page.goto((dest / "review.html").resolve().as_uri())
            page.keyboard.press("Tab")
            page.keyboard.press("Enter")
            if (
                page.locator("details[open]").count() != 1
                or page.evaluate("document.documentElement.scrollWidth") > 375
            ):
                raise ValueError("mobile layout or keyboard activation failed")
            page.screenshot(path="docs/mobile.png", full_page=True)
        finally:
            stream.close()
            browser.close()
    print(ffmpeg.count_frames_and_secs(str(dest / "boundary-receipts.mp4")))


if __name__ == "__main__":
    main()
