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
file=$RESIM_IMAGE/$2
$GHIDRA/support/analyzeHeadless /home/mike $project_name \
      -import "$file" \
      -scriptPath /home/mike/git/RESimGhidraPlugins/ghidra_scripts \
      -postScript DumpRESimArtifacts.java
