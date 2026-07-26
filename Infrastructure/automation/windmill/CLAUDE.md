# Windmill Workflow — Claude Code Instructions

## Timestamps
Always update "Last changed" comments with the actual current date 
and time using: date '+%Y-%m-%d %H:%M'
Never hardcode or guess the time. Never use 00:00.

## File permissions
- May read/write any file in this directory and subdirectories
- Do not touch files outside this directory
- May run kubectl, curl, uv, pip, python3 without confirmation
- May download from windmill.dev, pypi.org, github.com without confirmation

## Dependencies
- Use uv for all Python dependency management
- Never use pip directly
