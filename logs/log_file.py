"""Read a log file, one log per line."""

import hashlib
import re

LEVEL_PATTERN = re.compile(r'\[(debug|info|notice|warn|warning|error|crit|critical)\]', re.IGNORECASE)
LEVEL_NAMES = {'NOTICE': 'INFO', 'WARN': 'WARNING', 'CRIT': 'ERROR', 'CRITICAL': 'ERROR'}


def read_level(line):
    """Find the level in a line such as "[date] [error] message". INFO if there is none."""
    match = LEVEL_PATTERN.search(line)
    if not match:
        return 'INFO'
    level = match.group(1).upper()
    return LEVEL_NAMES.get(level, level)


def read_logs(path):
    """Yield the logs of a file, with an id made from the file name, line number and text."""
    with open(path, encoding='utf-8', errors='replace') as file:
        for number, line in enumerate(file, start=1):
            message = line.strip()
            if not message:
                continue
            key = f'{path.name}:{number}:{message}'
            yield {
                '_id': hashlib.sha256(key.encode()).hexdigest()[:32],
                'message': message,
                'source': path.name,
                'level': read_level(message),
            }
