class OpenClaimsError(Exception):
    pass


class SSRFValidationError(OpenClaimsError):
    pass


class FileMissingError(OpenClaimsError):
    pass


class InvalidFileExtensionError(OpenClaimsError):
    pass


class FileNotReadableError(OpenClaimsError):
    pass


class CorruptedMetadataError(OpenClaimsError):
    pass


class InvalidSignatureError(OpenClaimsError):
    pass
