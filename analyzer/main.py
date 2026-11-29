import json
import sys
from scanner.orchestrator import scan_repository

def main():
    target = sys.argv[1] if len(sys.argv) > 1 else "sample_repositories"
    result = scan_repository(target)
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()