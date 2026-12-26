# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_data_files
from PyInstaller.utils.hooks import collect_all

datas = [('assets/landesk.ico', 'assets'), ('assets/landesk.png', 'assets')]
binaries = []
hiddenimports = ['pystray._win32']
datas += collect_data_files('certifi')
tmp_ret = collect_all('customtkinter')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]


a = Analysis(
    ['client_main.py'],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        'landesk.lanrelay',
        'landesk.lanrelay_tun',
        'landesk.lanrelay_fw',
        'landesk.lanrelay_service',
        'landesk.ui.lanrelay_app',
        'landesk.ui.lanrelay_dashboard',
        'landesk.ui.lanrelay_dialog',
    ],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='LanDeskClient',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['assets/landesk.ico'],
)
