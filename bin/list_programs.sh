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
echo "Listing programs for project $project_name"
$GHIDRA/support/analyzeHeadless /home/mike $project_name \
    -process \
    -noanalysis \
    -recursive \
    -readonly \
    -scriptPath /home/mike/git/RESimGhidraPlugins/ghidra_scripts \
    -postScript ListPrograms.java 2>&1 \
  | grep "ListPrograms.java>" \
  | sed 's/.*ListPrograms.java> //'
