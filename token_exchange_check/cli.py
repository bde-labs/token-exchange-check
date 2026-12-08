import sys
from typing import List

from .checks import check_exchange
from .findings import SEVERITIES
from .records import RecordError, load_exchanges

USAGE = 'usage: python3 -B -m token_exchange_check FILE...'


def main(argv: List[str]) -> int:
    if not argv or any(arg.startswith('-') for arg in argv):
        print(USAGE, file=sys.stderr)
        return 2
    files = []
    for path in argv:
        try:
            with open(path, 'rb') as handle:
                data = handle.read()
        except OSError:
            print('error: %s: cannot read file' % path, file=sys.stderr)
            return 2
        try:
            exchanges = load_exchanges(data)
        except RecordError as exc:
            print('error: %s: %s' % (path, exc), file=sys.stderr)
            return 2
        files.append((path, exchanges))
    counts = {severity: 0 for severity in SEVERITIES}
    total = 0
    for path, exchanges in files:
        for exchange in exchanges:
            total += 1
            for finding in check_exchange(exchange):
                counts[finding.severity] += 1
                print('%s:%s %s %s: %s' % (path, exchange.id, finding.check, finding.severity, finding.message))
    print('summary: files=%d exchanges=%d error=%d warning=%d info=%d' % (len(files), total, counts['error'], counts['warning'], counts['info']))
    print('not verified offline: signatures, keys, token validity, authorization policy')
    return 1 if counts['error'] else 0


def main_cli() -> int:
    """Console-script entry point: run main() on the process arguments."""
    return main(sys.argv[1:])
