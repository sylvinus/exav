#!/bin/sh
# Rebuild the RAR5 fixtures of crates/exav-unpack/tests/fixtures/rar5 whose
# members carry the EICAR test string: encrypted members and headers, file
# copies and hard links, plain and solid.
#
#   scripts/build-rar5-past-limit-fixtures.sh
#
# Needs `rar` 7.x and python3. The fixtures in the repository were made with
# RAR 7.23. The archives are written XOR 0x5A under a `.xor` suffix (see the
# fixtures README). Hard links need a file system that has them: the work
# directory is under $TMPDIR.
#
#   note.txt     30 lines of text, compressed
#   dropper.txt  60 lines of text with the EICAR test string in the middle,
#                compressed
#   eicar.txt    the EICAR test string alone, which RAR stores
#   list.txt     60 lines of text that hold nothing, compressed
set -eu

here=$(cd "$(dirname "$0")" && pwd)
dir="$here/../crates/exav-unpack/tests/fixtures/rar5"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

# Two halves, so that this file does not hold the test string itself.
eicar=$(printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-' 'TEST-FILE!$H+H*')
printf '%s' "$eicar" >eicar.txt
i=0
while [ $i -lt 30 ]; do
    i=$((i + 1))
    echo "line $i of a plain note with some words in it"
done >note.txt
i=0
while [ $i -lt 60 ]; do
    i=$((i + 1))
    [ $i -eq 30 ] && printf '%s\n' "$eicar"
    echo "row $i of a text that holds a test string"
done >dropper.txt
i=0
while [ $i -lt 60 ]; do
    i=$((i + 1))
    echo "entry $i of a list that holds nothing"
done >list.txt
cp list.txt list_copy.txt
cp dropper.txt dropper_copy.txt
cp eicar.txt eicar_copy.txt
ln note.txt note_link.txt

mask() { # archive name
    python3 -c 'import sys; sys.stdout.buffer.write(bytes(b ^ 0x5A for b in open(sys.argv[1], "rb").read()))' \
        "$1" >"$dir/$2.xor"
}

# Everything is archived at -m3 with a 128 KB dictionary, so a decoder needs
# no more than that, and the names are stored without their path.
pack() { # name args...
    name=$1
    shift
    rm -f "$name"
    rar a "$name" -idq -ep -m3 -md128k "$@" >/dev/null
    mask "$name" "$name"
}

# Encrypted members, then members and headers; `infected` is a password exav
# tries on its own.
pack eicar_enc.rar -pinfected note.txt dropper.txt eicar.txt
pack eicar_enc_hp.rar -hpinfected note.txt dropper.txt eicar.txt
pack eicar_enc_stored.rar -m0 -pinfected note.txt eicar.txt
pack eicar_enc_solid.rar -s -pinfected note.txt dropper.txt eicar.txt
pack eicar_enc_solid_hp.rar -s -hpinfected note.txt dropper.txt eicar.txt
# Links: a copy of a compressed member and of a stored one, then the same in a
# solid group, under a password, and hard links.
pack eicar_copy.rar -oi1:1 note.txt dropper.txt eicar.txt dropper_copy.txt eicar_copy.txt
pack eicar_copy_solid.rar -s -ds -oi1:1 note.txt dropper.txt eicar.txt dropper_copy.txt eicar_copy.txt
pack eicar_copy_enc.rar -pinfected -oi1:1 note.txt dropper.txt eicar.txt dropper_copy.txt eicar_copy.txt
pack eicar_hard.rar -oh note.txt note_link.txt dropper.txt eicar.txt
# The same with nothing in the members.
pack clean_copy.rar -oi1:1 note.txt list.txt list_copy.txt
pack clean_copy_solid.rar -s -ds -oi1:1 note.txt list.txt list_copy.txt
pack clean_copy_enc.rar -pinfected -oi1:1 note.txt list.txt list_copy.txt
