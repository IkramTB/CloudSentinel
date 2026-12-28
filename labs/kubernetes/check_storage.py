import shutil
import sys

minimum_d = float(sys.argv[1]) if len(sys.argv) > 1 else 30

for disk, minimum in [
    ("/mnt/c", 15),
    ("/mnt/d", minimum_d),
]:
    free = shutil.disk_usage(disk).free / 1024**3

    print(f"{disk}: {free:.3f} Gio libres")

    if free <= minimum:
        raise SystemExit("STOP : stockage insuffisant")

print("STOCKAGE OK")
