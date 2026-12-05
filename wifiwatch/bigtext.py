"""3-line block letters for the status banner (only the letters it uses)."""

# 5-row bitmaps, '#' = on. Rendered with half blocks so each glyph is 3 terminal rows.
GLYPHS = {
    "A": [".##.", "#..#", "####", "#..#", "#..#"],
    "D": ["###.", "#..#", "#..#", "#..#", "###."],
    "E": ["####", "#...", "###.", "#...", "####"],
    "G": [".###", "#...", "#.##", "#..#", ".###"],
    "I": ["###", ".#.", ".#.", ".#.", "###"],
    "L": ["#...", "#...", "#...", "#...", "####"],
    "N": ["#..#", "##.#", "#.##", "#..#", "#..#"],
    "O": [".##.", "#..#", "#..#", "#..#", ".##."],
    "R": ["###.", "#..#", "###.", "#.#.", "#..#"],
    "T": ["#####", "..#..", "..#..", "..#..", "..#.."],
    "W": ["#...#", "#...#", "#.#.#", "#.#.#", ".#.#."],
    " ": ["..", "..", "..", "..", ".."],
}
_HALF = {(True, True): "█", (True, False): "▀", (False, True): "▄", (False, False): " "}


def render(text):
    """Return 3 strings. Unknown characters fall back to plain text on the middle row."""
    rows = ["", "", ""]
    for ch in text.upper():
        g = GLYPHS.get(ch)
        if g is None:
            rows[0] += " " * len(ch)
            rows[1] += ch
            rows[2] += " " * len(ch)
            continue
        g = g + ["." * len(g[0])]  # pad to 6 pixel rows
        for r in range(3):
            top, bot = g[2 * r], g[2 * r + 1]
            rows[r] += "".join(_HALF[(a == "#", b == "#")] for a, b in zip(top, bot)) + " "
    return rows
