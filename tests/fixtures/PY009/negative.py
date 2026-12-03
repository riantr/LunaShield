hashlib.sha256(data)
hashlib.md5(data, usedforsecurity=False)
class Digest:
    def md5(self, data):
        return data

Digest().md5(data)
