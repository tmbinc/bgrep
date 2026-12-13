#!/bin/bash

readonly SCRIPT_PATH="$(dirname "$0")"

PREPARE=1

if [ $# -gt 0 ];then
 echo Skipping test preparation.
 PREPARE=0
fi

if [ $PREPARE -eq 1 ]; then
 echo Preparing tests for bgrep

 rm -f /tmp/bgrep*

 #
 # create files with AAA...A BBBC AAA...A
 # to find the sequence "BBB" == 0x424242
 #
 for index in `seq 0 1025`;do
  fileIndex=`printf "%04i" ${index}`
  perl -e 'print "A"x'"${index}"';print "BBBC";print "A"x20;' > /tmp/bgrepTest${fileIndex}.txt
  printf "%08x\n" ${index} >> /tmp/bgrepExpectedResult.txt
 done

 #
 # create files with AAA...A BBB
 # to find the sequence "BBB" == 0x424242
 #
 for index in `seq 1020 1025`;do
  perl -e 'print "A"x'"${index}"';print "BBB"' > /tmp/bgrepTestSpecial${index}.txt
  printf "%08x\n" ${index} >> /tmp/bgrepExpectedResult.txt
 done

 #
 # create sparse files to test -S (skip holes)
 # bgrepSparseTest: 100KiB of 'A', a 64MiB hole, then "BBBC", then 20KiB of 'A'
 # bgrepSparseTail: "BBBC" at offset 0, then a 64MiB hole to EOF
 # bgrepSparseHole: an all-hole 64MiB file (zeros only)
 #
 SPARSE_PRE=102400
 SPARSE_HOLE=67108864
 perl -e 'open(F, "+>", $ARGV[0]) or die; print F "A" x $ARGV[1]; seek(F, $ARGV[1] + $ARGV[2], 0); print F "BBBC"; print F "A" x 20480; close F' /tmp/bgrepSparseTest.txt ${SPARSE_PRE} ${SPARSE_HOLE}
 printf "%08x\n" $((SPARSE_PRE + SPARSE_HOLE)) > /tmp/bgrepSparseExpectedResult.txt

 perl -e 'open(F, "+>", $ARGV[0]) or die; print F "BBBC"; seek(F, 4 + $ARGV[1], 0); print F "A"; close F' /tmp/bgrepSparseTail.txt ${SPARSE_HOLE}
 printf "00000000\n" > /tmp/bgrepSparseTailExpectedResult.txt

 perl -e 'open(F, "+>", $ARGV[0]) or die; truncate(F, $ARGV[1]); close F' /tmp/bgrepSparseHole.txt ${SPARSE_HOLE}

fi

#
# Test execution
#
echo Testing bgrep
echo "${SCRIPT_PATH}/../bgrep 424242 /tmp/bgrepTest* | sed 's/^.*: //g' > /tmp/results.txt"

"${SCRIPT_PATH}"/../bgrep 424242 /tmp/bgrepTest* | sed 's/^.*: //g' > /tmp/results.txt

echo -e "\nDifferences between /tmp/results.txt and /tmp/bgrepExpectedResult.txt (arg):"

diff -u /tmp/results.txt /tmp/bgrepExpectedResult.txt || exit 1

echo "424242" | xxd -p -r > /tmp/bgrep-pattern

"${SCRIPT_PATH}"/../bgrep -f /tmp/bgrep-pattern /tmp/bgrepTest* | sed 's/^.*: //g' > /tmp/results.txt

echo -e "\nDifferences between /tmp/results.txt and /tmp/bgrepExpectedResult.txt (file):"

diff -u /tmp/results.txt /tmp/bgrepExpectedResult.txt || exit 1

echo "424242" | xxd -p -r > /tmp/bgrep-pattern
echo "FFFFFF" | xxd -p -r > /tmp/bgrep-mask

"${SCRIPT_PATH}"/../bgrep -f /tmp/bgrep-pattern -m /tmp/bgrep-mask /tmp/bgrepTest* | sed 's/^.*: //g' > /tmp/results.txt

echo -e "\nDifferences between /tmp/results.txt and /tmp/bgrepExpectedResult.txt (file+mask):"

diff -u /tmp/results.txt /tmp/bgrepExpectedResult.txt || exit 1

# -S: a hole between matches must not prevent finding the match after it
# (and plain search should find it too, holes read as zeros)
# bgrepSparseTest and bgrepSparseTail each contain exactly one "BBB"

echo "Testing -S (skip holes): bgrepSparseTest"
"${SCRIPT_PATH}"/../bgrep -S 424242 /tmp/bgrepSparseTest.txt | sed 's/^.*: //g' > /tmp/results.txt
diff -u /tmp/results.txt /tmp/bgrepSparseExpectedResult.txt || exit 1

"${SCRIPT_PATH}"/../bgrep 424242 /tmp/bgrepSparseTest.txt | sed 's/^.*: //g' > /tmp/results.txt
diff -u /tmp/results.txt /tmp/bgrepSparseExpectedResult.txt || exit 1

echo "Testing -S (skip holes): bgrepSparseTail (hole after the match)"
"${SCRIPT_PATH}"/../bgrep -S 424242 /tmp/bgrepSparseTail.txt | sed 's/^.*: //g' > /tmp/results.txt
diff -u /tmp/results.txt /tmp/bgrepSparseTailExpectedResult.txt || exit 1

# an all-hole file is all zeros: -S must report no match for a zero pattern
# (some filesystems materialize small holes; only enforce this when the
# file is actually sparse)
echo "Testing -S (skip holes): bgrepSparseHole (no zero matches in a hole)"
"${SCRIPT_PATH}"/../bgrep -S 0000 /tmp/bgrepSparseHole.txt > /tmp/results.txt
if [ -s /tmp/results.txt ];then
 fileSize=$(stat -f%z /tmp/bgrepSparseHole.txt 2>/dev/null || stat -c%s /tmp/bgrepSparseHole.txt)
 fileBlocks=$(stat -f%b /tmp/bgrepSparseHole.txt 2>/dev/null || stat -c%b /tmp/bgrepSparseHole.txt)
 if [ $((fileBlocks * 512)) -lt "$fileSize" ];then
  echo "unexpected zero matches inside an all-hole file"
  exit 1
 fi
 echo "file was materialized by the filesystem, skipping all-hole check"
fi
