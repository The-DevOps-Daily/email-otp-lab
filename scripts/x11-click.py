"""Click a point on the X screen with XTEST. Browser permission prompts live
outside the page, where Playwright cannot click, so stage 5 uses this under
xvfb-run. Usage: python3 scripts/x11-click.py X Y  (needs python-xlib)."""
import sys
import time

from Xlib import X, display
from Xlib.ext import xtest

x, y = int(sys.argv[1]), int(sys.argv[2])
d = display.Display()
xtest.fake_input(d, X.MotionNotify, x=x, y=y)
d.sync()
time.sleep(0.2)
xtest.fake_input(d, X.ButtonPress, 1)
xtest.fake_input(d, X.ButtonRelease, 1)
d.sync()
print(f"clicked {x},{y}")
