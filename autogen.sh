#!/bin/sh
# Run this to generate configure, Makefile.in's, etc

(autoreconf --version) < /dev/null > /dev/null 2>&1 || {
  (autoconf --version) < /dev/null > /dev/null 2>&1 || {
    echo
    echo "**Error**: You must have the GNU Build System (autoconf, automake,"
    echo "libtool, etc) as well as pkg-config and libgcrypt-dev to update the"
    echo "ntfs-3g build system.  Download the appropriate packages for your"
    echo "distribution, or get the source tar balls from"
    echo "ftp://ftp.gnu.org/pub/gnu/."
    exit 1
  }
  echo
  echo "**Error**: Your version of autoconf is too old (you need at least 2.57)"
  echo "to update the ntfs-3g build system.  Download the appropriate updated"
  echo "package for your distribution, or get the source tar ball from"
  echo "ftp://ftp.gnu.org/pub/gnu/."
  exit 1
}

echo Running autoreconf --verbose --install --force
autoreconf --verbose --install --force || {
    echo
    echo "**Error**: Generating the ntfs-3g build system failed. Make sure that"
    echo "you have all the required dependencies including autoconf, automake,"
    echo "libtool, pkg-config and libgcrypt-dev."
    exit 1
}
