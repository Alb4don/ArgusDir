class ArgusError(Exception):
    exit_code = 2


class InputError(ArgusError, ValueError):
    pass


class ScopeError(InputError):
    pass


class ExcludedPath(ArgusError):
    pass


class WindowClosed(ArgusError):
    exit_code = 3


class StopRequested(ArgusError):
    exit_code = 130


class TransportFailure(ArgusError):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class Unreachable(ArgusError):
    exit_code = 4


class StoreError(ArgusError):
    pass


class StoreLocked(StoreError):
    pass
