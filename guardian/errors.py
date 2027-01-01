class AppError(Exception):
    """An error the interface can translate. `code` maps to the key err.<code>."""

    def __init__(self, code, **params):
        super().__init__(code)
        self.code, self.params = code, params
