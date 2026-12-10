"""No HTTP enrollment endpoint: access is restricted by the coordinator's operating system."""
import argparse
from pathlib import Path

from ztc_auth import ProblemError


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("org-id", "org-slug", "publisher-account", "public-key-file", "verified-fingerprint",
                 "verified-source", "operator"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--acknowledge-verified-provenance", action="store_true", required=True)
    args = vars(parser.parse_args())
    args.pop("acknowledge_verified_provenance")
    path = Path(args.pop("public_key_file"))
    try:
        with path.open("rb") as stream:
            args["public_pem"] = stream.read(4097)
        from ..main import create_app
        record, replayed = create_app().state.gateway_enrollment.enroll(**args)
    except ProblemError as error:
        print(f"Enrollment refused: {error.code}.")
        return 1
    except Exception:
        print("Enrollment unavailable; check operator configuration.")
        return 1
    print(f"Gateway enrollment {'already recorded' if replayed else 'recorded'}: {record['org_id']}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
