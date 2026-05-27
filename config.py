import os

# Flag - set via environment variable
FLAG = os.environ.get("FLAG", "QA{r3d4ct3d}")

# DH parameters
DH_BITS = 512  # 512-bit prime (smooth p-1)

# Maximum DH exchanges per session
MAX_EXCHANGES = int(os.environ.get("MAX_EXCHANGES", "100"))

# Server configuration
HOST = "0.0.0.0"
PORT = int(os.environ.get("PORT", "10002"))
