import hashlib

from minio.error import S3Error

from app.integrity_storage import restore_n1_from_n2


class FakeResponse:
    def __init__(self, data):
        self.data = data

    def read(self):
        return self.data

    def close(self):
        pass

    def release_conn(self):
        pass


class FakeMinio:
    def __init__(self, data=None, missing=False):
        self.data = data
        self.missing = missing
        self.put_count = 0
        self.get_count = 0

    def get_object(self, bucket, key):
        self.get_count += 1
        if self.missing:
            raise S3Error(
                "NoSuchKey", "Object missing", "/" + key,
                "request-id", "host-id", None
            )
        return FakeResponse(self.data)

    def put_object(self, bucket, key, stream, length, content_type):
        self.put_count += 1
        self.data = stream.read()
        self.missing = False

        class Result:
            version_id = "fake-version-1"

        return Result()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def test_corrupted_n1():
    original = b'{"event":"valid"}'
    n1 = FakeMinio(b'{"event":"corrupted"}')
    n2 = FakeMinio(original)

    result = restore_n1_from_n2(n1, n2, "batches/test.json", sha256(original))

    assert result["status"] == "restored"
    assert n1.data == n2.data == original
    assert n1.put_count == 1
    print("TEST 1 OK : N1 corrompu restaure depuis N2")


def test_valid_n1():
    original = b'{"event":"valid"}'
    n1 = FakeMinio(original)
    n2 = FakeMinio(b"unused")

    result = restore_n1_from_n2(n1, n2, "batches/test.json", sha256(original))

    assert result["status"] == "already_valid"
    assert n1.put_count == 0
    assert n2.get_count == 0
    print("TEST 2 OK : N1 valide, aucune ecriture")


def test_corrupted_n2():
    original = b'{"event":"valid"}'
    n1_original = b'{"event":"corrupted"}'
    n1 = FakeMinio(n1_original)
    n2 = FakeMinio(b'{"event":"also-corrupted"}')

    try:
        restore_n1_from_n2(n1, n2, "batches/test.json", sha256(original))
        raise AssertionError("La copie N2 corrompue aurait du etre refusee")
    except ValueError as exc:
        assert "N2 copy is corrupted" in str(exc)

    assert n1.data == n1_original
    assert n1.put_count == 0
    print("TEST 3 OK : N2 corrompu refuse, N1 non modifie")


def test_missing_n1():
    original = b'{"event":"valid"}'
    n1 = FakeMinio(missing=True)
    n2 = FakeMinio(original)

    result = restore_n1_from_n2(n1, n2, "batches/test.json", sha256(original))

    assert result["status"] == "restored"
    assert n1.data == original
    assert n1.put_count == 1
    print("TEST 4 OK : N1 absent restaure depuis N2")


if __name__ == "__main__":
    test_corrupted_n1()
    test_valid_n1()
    test_corrupted_n2()
    test_missing_n1()
    print("\nSUCCESS : les 4 tests de restauration sont passes.")
