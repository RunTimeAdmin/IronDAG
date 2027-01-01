# Windows Build Guide - IronDAG Desktop

**Complete step-by-step guide for compiling the IronDAG Desktop application on Windows**

---

## Prerequisites Installation

### 1. Install Visual Studio Build Tools 2022

**Required for Rust MSVC toolchain and Tauri compilation**

1. Download: [Visual Studio Build Tools 2022](https://visualstudio.microsoft.com/downloads/#build-tools-for-visual-studio-2022)
2. Run the installer
3. Select **"Desktop development with C++"**
4. Ensure these components are checked:
   - MSVC v143 - VS 2022 C++ x64/x86 build tools
   - Windows 10 SDK (10.0.19041.0 or later)
   - C++ CMake tools for Windows
5. Click **Install** (requires ~6GB disk space)
6. Restart your computer after installation

### 2. Install Node.js

**Required for React frontend and npm package management**

1. Download: [Node.js LTS](https://nodejs.org/en/download/)
2. Run the installer (use default settings)
3. Verify installation:
   ```powershell
   node --version  # 20.19 or later in the 20 series, or 22.12 or later
   ```

### 3. Install Rust

**Required for Tauri backend**

1. Download: [rustup-init.exe](https://rustup.rs/)
2. Run the installer
3. Choose option **1** (Proceed with installation - default)
4. Restart your terminal/PowerShell
5. Verify installation:
   ```powershell
   rustup --version
   ```

---

## Building the Desktop App

### Step 1: Clone the Repository

```powershell
# Clone the IronDAG repository
git clone https://github.com/RunTimeAdmin/IronDAG.git
cd IronDAG\irondag-desktop
```

### Step 2: Install Dependencies

```powershell
# Install Node.js dependencies
npm install
```

### Step 3: Build the Application

```powershell
# Build the desktop application (Release mode)
npm run tauri build
```

**Build time:** 3-5 minutes (first build may take longer due to Rust compilation)

**Expected output:**
```
   Compiling irondag-desktop v0.2.2
    Finished `release` profile [optimized] target(s) in 3m 24s
    Finished 2 bundles at:
```

### Step 4: Locate the Installer

**Installers:**
```
irondag-desktop\src-tauri\target\release\bundle\msi\IronDAG Desktop_0.2.2_x64_en-US.msi
irondag-desktop\src-tauri\target\release\bundle\nsis\IronDAG Desktop_0.2.2_x64-setup.exe
```

**Portable EXE:**
```
irondag-desktop\src-tauri\target\release\irondag-desktop.exe
```

---

## Installation

### Option 1: MSI Installer (Recommended)

1. Double-click `IronDAG Desktop_0.2.2_x64_en-US.msi`
2. Click **Next** through the installation wizard
3. Choose installation location (default: `C:\Program Files\IronDAG Desktop`)
4. Click **Install**
5. Desktop shortcut will be created automatically

### Option 2: Portable EXE

1. Copy `irondag-desktop.exe` to any folder
2. Run directly (no installation required)
3. Create shortcut manually if desired

---

## Running the Application

### Step 1: Start the IronDAG Node

**Open PowerShell:**
```powershell
cd path\to\irondag\irondag-blockchain
cargo run --release --bin irondagd
```

**Wait for:**
```
Node initialization complete - ready to accept RPC requests
```

The node also prints an `RPC API KEY`. Copy it.

### Step 2: Launch the Desktop App

**From Start Menu:**
- Search for "IronDAG Desktop"
- Click to launch

**Or from Command Line:**
```powershell
& "C:\Program Files\IronDAG Desktop\irondag-desktop.exe"
```

### Step 3: Set the API Key

In the Settings tab, paste the key into **API Key** and click **Set**. The Dashboard then shows the node's status.

To have the app start the node instead, copy `irondag-blockchain\target\release\irondagd.exe` into the folder that holds `irondag-desktop.exe` and use **Start Node** in the Dashboard tab.

---

## Troubleshooting

### Build Errors

#### Error: "link.exe not found"

**Problem:** Visual Studio Build Tools not installed or not in PATH

**Solution:**
```powershell
# List every link.exe that Visual Studio has installed
& "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -all -products * -find 'VC\Tools\MSVC\*\bin\Hostx64\x64\link.exe'
```

If it prints nothing, reinstall Visual Studio Build Tools with C++ components.

#### Error: "failed to run custom build command for `tauri-build`"

**Problem:** Missing Windows SDK

**Solution:**
1. Open Visual Studio Installer
2. Click **Modify** on Build Tools 2022
3. Ensure "Windows 10/11 SDK" is checked
4. Click **Modify** to install

#### Error: "EPERM: operation not permitted"

**Problem:** File locked by another process

**Solution:**
```powershell
# Stop the node, the app and any build
Get-Process irondagd, irondag-desktop, cargo -ErrorAction SilentlyContinue | Stop-Process

# Rebuild
npm run tauri build
```

### Connection Issues

#### "Not connected to node"

**Problem:** The app cannot reach the node, or has no API key for it. For `Unauthorized: Invalid or missing API key`, set the key in the Settings tab.

**Solution:**
1. Verify node is running:
   ```powershell
   Test-NetConnection -ComputerName 127.0.0.1 -Port 8546
   ```
   Should return: `TcpTestSucceeded: True`

2. Test RPC manually:
   ```powershell
   $body = @{jsonrpc='2.0'; method='eth_blockNumber'; params=@(); id=1} | ConvertTo-Json
   Invoke-WebRequest -Uri 'http://127.0.0.1:8546' -Method POST -ContentType 'application/json' -Body $body
   ```
   Should return: `{"jsonrpc":"2.0","result":"0x...","id":1}`

---

## Development Mode (For Testing)

**Terminal 1 - Start Node:**
```powershell
cd irondag-blockchain
cargo run --release --bin irondagd
```

**Terminal 2 - Start Desktop App (Dev Mode):**
```powershell
cd irondag-desktop
npm run tauri dev
```

**Benefits:**
- Hot reload for frontend changes
- DevTools accessible (Ctrl+Shift+I)
- Faster iteration for development

---

## System Requirements

**Minimum:**
- Windows 10 (64-bit, version 1909 or later)
- Intel/AMD x64 processor
- 4GB RAM
- 500MB disk space
- Internet connection

**Recommended:**
- Windows 11 (64-bit)
- Intel/AMD x64 processor (4+ cores)
- 8GB RAM
- 1GB disk space (for blockchain data)
- Broadband internet connection

---

## Build Artifacts

After successful build, you'll have:

1. **MSI Installer**
   - Location: `src-tauri\target\release\bundle\msi\IronDAG Desktop_0.2.2_x64_en-US.msi`
   - Size: ~15MB
   - Includes: Application + Dependencies

2. **Portable EXE** (No Installation)
   - Location: `src-tauri\target\release\irondag-desktop.exe`
   - Size: ~12MB
   - Requires: No installation, run directly

3. **Debug Symbols** (For Development)
   - Location: `src-tauri\target\release\irondag-desktop.pdb`
   - Size: ~3MB

---

## Security Notes

**Code Signing:**
- Current build is **unsigned** (development version)
- Windows SmartScreen may show warning
- For production, obtain code signing certificate

**Antivirus:**
- Some antivirus may flag unsigned executables
- Add exception for `irondag-desktop.exe` if needed
- Source code is open and auditable

---

## Support

**Issues:** https://github.com/RunTimeAdmin/IronDAG/issues  
**Documentation:** https://github.com/RunTimeAdmin/IronDAG/blob/main/wiki/Home.md  

