#!/bin/bash
if [ -z "$GHIDRA" ]; then
    echo "Define GHIDRA env"
    exit 1
fi
if [ -z "$RESIM_IMAGE" ]; then
    echo "Define RESIM_IMAGE env"
    exit 1
fi
project_name=$1
file=$2
echo "Dumping artifacts for $file"
$GHIDRA/support/analyzeHeadless /home/mike $project_name \
    -process "$file" \
    -noanalysis \
    -readonly \
    -scriptPath /home/mike/git/RESimGhidraPlugins/ghidra_scripts \
    -postScript DumpRESimArtifacts.java
