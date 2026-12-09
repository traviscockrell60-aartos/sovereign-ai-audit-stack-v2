import subprocess
import json
import os

def run(cmd):
    try:
        return subprocess.check_output(
            cmd, shell=True, stderr=subprocess.STDOUT
        ).decode().strip()
    except:
        return "Unavailable"

def prop(name):
    return run(f"getprop {name}")

def analyze():
    print("\n===== BOOTLOADER AI SCANNER =====\n")

    device = prop("ro.product.model")
    brand = prop("ro.product.brand")
    android = prop("ro.build.version.release")

    unlocked = prop("ro.boot.flash.locked")
    verified = prop("ro.boot.verifiedbootstate")
    secure = prop("ro.secure")
    bootmode = prop("ro.bootmode")

    print("[DEVICE]")
    print("Brand:", brand)
    print("Model:", device)
    print("Android:", android)

    print("\n[BOOTLOADER]")
    print("Flash locked:", unlocked)
    print("Verified boot:", verified)
    print("Boot mode:", bootmode)

    print("\n[SECURITY]")
    print("Secure:", secure)

    print("\n[AI ANALYSIS]")

    if unlocked == "0":
        print("Bootloader appears UNLOCKED.")
    elif unlocked == "1":
        print("Bootloader appears LOCKED.")
    else:
        print("Bootloader status UNKNOWN.")

    if verified == "orange":
        print("Warning: Verified Boot reports an unlocked state.")
    elif verified == "green":
        print("Verified Boot reports a locked, verified state.")
    elif verified == "yellow":
        print("Verified Boot reports a custom trust configuration.")

    print("\nScan complete.")

if __name__ == "__main__":
    analyze()
