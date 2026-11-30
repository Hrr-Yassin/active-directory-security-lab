"""Resource-limited parsing process. Receives only an approved basename and file bytes."""
import logging
import resource
import sys

from .documents import MAX_UPLOAD, parse_document


def main() -> int:
    resource.setrlimit(resource.RLIMIT_CPU, (8, 8))
    resource.setrlimit(resource.RLIMIT_AS, (384 * 1024**2, 384 * 1024**2))
    logging.disable(logging.CRITICAL)
    try:
        result = parse_document(sys.argv[1], sys.stdin.buffer.read(MAX_UPLOAD + 1))
    except ValueError:
        return 1
    sys.stdout.write(result.model_dump_json())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
