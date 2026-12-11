# bash 5.1 at patch level 0, the original upstream release, built with the packaging of the
# core layer's bash recipe. It is here for the vulnerability demonstration: the NVD lists
# CVE-2022-3715 (CVSS 3.1 7.8, High) for bash 5.1 before patch 8, so Yocto's cve-check reports
# this version as Unpatched. Do not ship it.
require recipes-extended/bash/bash.inc

FILESEXTRAPATHS:prepend := "${COREBASE}/meta/recipes-extended/bash/bash:"

# GPL-2.0-or-later (< 4.0), GPL-3.0-or-later (>= 4.0)
LICENSE = "GPL-3.0-or-later"
LIC_FILES_CHKSUM = "file://COPYING;md5=d32239bcb673463ab874e80d47fae504"

SRC_URI = "${GNU_MIRROR}/bash/${BP}.tar.gz;name=tarball \
           file://mkbuiltins_have_stringize.patch \
           file://build-tests.patch \
           file://test-output.patch \
           file://run-ptest \
           file://run-bash-ptests \
           file://fix-run-builtins.patch \
           "

SRC_URI[tarball.sha256sum] = "cc012bc860406dcf42f64431bcd3d2fa7560c02915a601aba9cd597a39329baa"

DEBUG_OPTIMIZATION:append:armv4 = " ${@bb.utils.contains('TUNE_CCARGS', '-mthumb', '-fomit-frame-pointer', '', d)}"
DEBUG_OPTIMIZATION:append:armv5 = " ${@bb.utils.contains('TUNE_CCARGS', '-mthumb', '-fomit-frame-pointer', '', d)}"

CFLAGS += "-std=gnu17"
BUILD_CFLAGS += "-std=gnu17"

# What the core layer's use_aclocal.patch does for bash 5.2, done here for 5.1, whose
# configure.ac differs: let aclocal collect the m4 files instead of including them directly.
do_configure:prepend() {
    sed -i '/^m4_include(\[m4\//d' ${S}/configure.ac
}

# glibc provides iconv itself. bash 5.1's configure, run with the newer gettext macros of this
# release, still asks for a separate libiconv, so the link line is corrected here.
EXTRA_OEMAKE += "LIBICONV="

BBCLASSEXTEND = "nativesdk"
