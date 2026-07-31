#!/usr/bin/env bash

DEST_DIR="word"
if [[ ! -d "$DEST_DIR" ]]; then
    mkdir -p "$DEST_DIR"
fi

for file in *.md; do
    pandoc "$file" -o "$DEST_DIR/${file%.md}.docx"
    echo "Converted $file to $DEST_DIR/${file%.md}.docx"
done
