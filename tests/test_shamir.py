import sys
sys.path.insert(0, "src")
from shamir_secret.shamir import combine, split


def test_any_threshold_recovers():
    shares = split(b"correct horse battery staple", 2, 3)
    assert combine(shares[:2]) == \
        b"correct horse battery staple"
    assert combine([shares[0], shares[2]]) == \
        b"correct horse battery staple"
    assert combine(shares) == \
        b"correct horse battery staple"


def test_insufficient_and_wrong_shares():
    shares = split(b"secret", 3, 5)
    try:
        combine(shares[:2])
        assert False
    except ValueError:
        pass
    other = split(b"other!", 3, 5)
    try:
        combine(shares[:2] + [other[2]])
        assert False
    except ValueError:
        pass


if __name__ == "__main__":
    import traceback
    failed = 0
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            try:
                _fn()
                print(f"PASS {_name}")
            except Exception:
                failed += 1
                traceback.print_exc()
    raise SystemExit(1 if failed else 0)
