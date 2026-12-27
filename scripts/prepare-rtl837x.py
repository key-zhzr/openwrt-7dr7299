#!/usr/bin/env python3
"""Stage a pinned RTL8372N DSA driver for the MT7988 6.12.118 tree."""
from pathlib import Path
import hashlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

DRIVER = 'd9cb66e9f76c62e2f21d47284f1d93ed2661cec8'
PHY = 'e306c16520196631b45965e94777c2fabe796dcf'
ARCHIVE_HASH = '9a0b6afe79c775812217634c391dd146103dbc8dfadf2515f3562d49fdd8a227'
PHY_HASH = 'ae90766867395f341673a1773348ea46514ade7831d0af7c359858e166bd887b'
REPO = 'airjinkela/rtl837x-dsa-driver'
OVERLAY = Path(__file__).resolve().parents[1]/'overlay'/'rtl837x-6.12'


def fetch(path, url, expected):
    subprocess.run(['curl', '-fsSL', '--retry', '3', '--connect-timeout', '15',
                    '--max-time', '180', url, '-o', str(path)], check=True)
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError('Unexpected digest for ' + path.name)


def stage(target, dts):
    tree = dts.read_text()
    old = 'reset-gpios = <&pio 57 GPIO_ACTIVE_HIGH>;'
    if tree.count(old) != 1 or 'compatible = "realtek,rtl8372n";' not in tree:
        raise ValueError('Review switch reset GPIO for this board')
    if target.exists():
        raise ValueError('Refusing to merge old and new driver recipes')
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        archive, phy = tmp/'driver.tar.gz', tmp/'legacy.c'
        fetch(archive, f'https://codeload.github.com/{REPO}/tar.gz/{DRIVER}', ARCHIVE_HASH)
        fetch(phy, f'https://raw.githubusercontent.com/{REPO}/{PHY}/src/rtl837x_intphy_patch.c', PHY_HASH)
        build = tmp/'rtl837x-dsa'
        src = build/'src'
        src.mkdir(parents=True)
        with tarfile.open(archive) as tar:
            for member in tar:
                p = Path(member.name)
                if member.isfile() and p.parent.as_posix() == f'rtl837x-dsa-driver-{DRIVER}/src':
                    (src/p.name).write_bytes(tar.extractfile(member).read())
        subprocess.run(['patch', '-p1', '--batch', '--fuzz=0', '-i', str(OVERLAY/'compat.patch')],
                       cwd=build, check=True)
        leds = (src/'rtl837x_led.c').read_text()
        if ('fwnode_for_each_child_node_scoped' in leds or
                any(f'fwnode_for_each_child_node({child}s, {child})' not in leds or
                    f'fwnode_handle_put({child});' not in leds for child in ('port', 'led'))):
            raise ValueError('Check the 6.12 LED iteration and error-path node references')
        shutil.copyfile(OVERLAY/'Makefile', build/'Makefile')
        shutil.copyfile(OVERLAY/'rtl837x_7299_phy.c', src/'rtl837x_7299_phy.c')
        # Rev 2 in this model uses only v008. Preserve the old data tables
        # and the two setup phases, with the new driver's private type.
        old_phy = phy.read_text()
        data = old_phy[:old_phy.index('// V009')]
        helpers = old_phy[old_phy.index('static int uc1_sram_read_16b('):
                          old_phy.index('int patch_phy_v009(')]
        code = (data + helpers).replace('struct rtl837x_priv', 'struct realtek_priv')
        code = re.sub(r'^int patch_phy', 'static int patch_phy', code, flags=re.M)
        if code.count('static int patch_phy') != 4:
            raise ValueError('Incomplete internal PHY patch')
        (src/'rtl837x_v008.inc').write_text(code)
        sw = (src/'rtl8372n.c').read_text()
        for token in ('.port_fdb_add', '.port_fdb_del', '.port_bridge_flags', 'BR_LEARNING',
                      'BR_FLOOD', 'ds->assisted_learning_on_cpu_port = true',
                      '.conduit_state_change', 'rtl837x_7299_init_phys(priv)'):
            if token not in sw:
                raise ValueError('Missing driver feature: ' + token)
        shutil.copytree(build, target)
    # As of upstream commit d501859 the reset GPIO uses logical assertion.
    # Leave the RTL8261D (pin 21) and the NAND/Wi-Fi layout untouched.
    dts.write_text(tree.replace(old, 'reset-gpios = <&pio 57 GPIO_ACTIVE_LOW>;'))
    print('RTL8372N bridge learning', DRIVER, 'PHY rev2 v008', PHY)


if __name__ == '__main__':
    stage(Path(sys.argv[1]), Path(sys.argv[2]))
