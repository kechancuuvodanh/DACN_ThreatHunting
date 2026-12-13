GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
CYAN = "\033[96m"
DIM = "\033[2m"
BOLD = "\033[1m"
RESET = "\033[0m"
LINE_W = 96


def pad(text, width):
    s = str(text)
    if len(s) > width:
        return s[: width - 3] + "..."
    return s.ljust(width)
