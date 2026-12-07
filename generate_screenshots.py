import os
from PIL import Image, ImageDraw, ImageFont

def render_terminal(title: str, text_lines: list, output_filename: str):
    width = 1200
    line_height = 24
    padding = 24
    header_height = 50
    height = header_height + (len(text_lines) * line_height) + (padding * 2)

    img = Image.new("RGB", (width, height), color="#0b0f19")
    draw = ImageDraw.Draw(img)

    draw.rectangle([0, 0, width, header_height], fill="#111827")
    draw.ellipse([20, 18, 34, 32], fill="#ef4444")
    draw.ellipse([42, 18, 56, 32], fill="#f59e0b")
    draw.ellipse([64, 18, 78, 32], fill="#10b981")

    try:
        font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 15)
        title_font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 14)
    except:
        font = ImageFont.load_default()
        title_font = font

    draw.text((100, 17), title, fill="#9ca3af", font=title_font)

    y = header_height + padding
    for line, color in text_lines:
        draw.text((padding, y), line, fill=color, font=font)
        y += line_height

    os.makedirs(os.path.dirname(output_filename), exist_ok=True)
    img.save(output_filename)
    print(f"[+] Saved screenshot: {output_filename}")

if __name__ == "__main__":
    print("[*] Telemetry screenshot renderer ready.")
