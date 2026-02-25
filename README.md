# Blur Disable Vibration Mod

This project is a C++ based memory patching utility designed to permanently disable controller vibration in the game **Blur**. It utilizes **DLL Hijacking** to intercept the game's startup process and **AOB (Array of Bytes) Scanning** to modify the game's executable code in memory.

---

## ## Overview
The mod targets a specific logic gate in the game's assembly that determines whether to calculate vibration intensity or skip it. By forcing the game to always "skip" these calculations, controller vibration is neutralized at the engine level.

## ## How It Works

### 1. DLL Hijacking (Proxying)
The project compiles into a library named `version.dll`. This is a standard Windows system DLL.
* **The Location:** For the mod to work, the compiled `version.dll` must be placed in the same directory as `Blur.exe`.
* **The Trick:** When the game starts, it looks for `version.dll` in its own folder before checking the Windows system directory.
* **The Proxy:** The mod manually loads the *real* `version.dll` from the System directory and forwards all function calls (like `GetFileVersionInfoSizeW`) to it, ensuring the game remains stable and functional.
* **The Payload:** Upon loading, the mod creates a background thread to begin the patching process without freezing the game.

### 2. AOB Patching
The mod searches the game's memory for a unique signature (Array of Bytes): `51 80 79 0e 00 74`.
* Once found, it applies the following change at an offset of 5 bytes:
    * **Original Byte:** `74` (JE - Jump if Equal).
    * **Patched Byte:** `EB` (JMP - Jump Always).
* This forces the execution to jump directly to the "zero-out" return block, bypassing all vibration math.

---

## ## Installation (Windows)

1.  Compile the project in **Release | x86** mode.
2.  Copy the resulting `version.dll` file.
3.  Navigate to your **Blur installation directory** (where `Blur.exe` is located).
4.  Paste `version.dll` directly into that folder.

---

## ## Installation (Linux / Steam Deck / Proton)

On Linux-based systems using Wine or Proton, the system often prioritizes its own built-in libraries. You must manually tell Wine to use the "Native" (local) version of the DLL.

### Using Steam (Proton)
1.  Right-click **Blur** in your Steam Library.
2.  Select **Properties...** > **General**.
3.  In the **Launch Options** box, enter the following command:
    ```bash
    WINEDLLOVERRIDES="version=n,b" %command%
    ```

### Using Lutris / Wine
1.  Open your Wine configuration (`winecfg`) for the specific prefix.
2.  Go to the **Libraries** tab.
3.  Type `version` in the "New override for library" box and click **Add**.
4.  Ensure it is set to **(native, builtin)**.

---

## ## Technical Summary
* **Language:** C++.
* **Architecture:** x86 (32-bit).
* **Core Files:**
    * `dllmain.cpp`: Entry point; initializes the proxy and starts the patch thread.
    * `proxy.cpp`: Handles the hijacking of `version.dll` and exports.
    * `aob.cpp`: Contains the hex signature and the patching loop.

## ## Credits & References
The implementation logic for the **AOB Scanning** and **Memory Patching** functions used in this project was referenced from the [EldenRingMods](https://github.com/techiew/EldenRingMods) repository by techiew.