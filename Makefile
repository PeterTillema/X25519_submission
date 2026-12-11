# ----------------------------
# Makefile Options
# ----------------------------

NAME = DEMO
ICON = icon.png
DESCRIPTION = "CE C Toolchain Demo"
COMPRESSED = NO
LINKER_SCRIPT = relocate.ld

CFLAGS = -Wall -Wextra -Oz
CXXFLAGS = -Wall -Wextra -Oz
# Standalone layout: loadable .x25519.data scratch, placed by relocate.ld
override ASFLAGS += --defsym X25519_STANDALONE=1

# ----------------------------

include $(shell cedev-config --makefile)
