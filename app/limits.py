from pathlib import Path

from fastapi import HTTPException, UploadFile

from app.config import Settings

_CHUNK = 1024 * 1024


def enforce_limits(files: list[UploadFile], settings: Settings) -> None:
    if len(files) > settings.max_files_per_batch:
        raise HTTPException(
            status_code=413,
            detail=f"Máximo de {settings.max_files_per_batch} arquivos por lote "
                   f"(recebidos: {len(files)})")


def read_limited(file: UploadFile, max_bytes: int) -> bytes:
    """Lê o upload em blocos e aborta com 413 se passar do limite."""
    data = bytearray()
    while chunk := file.file.read(_CHUNK):
        data.extend(chunk)
        if len(data) > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Arquivo {file.filename!r} excede o limite de {max_bytes // (1024 * 1024)} MB")
    return bytes(data)


class ByteBudget:
    """Orçamento de bytes para o lote inteiro (soma de todos os arquivos)."""

    def __init__(self, total_bytes: int):
        self.remaining = total_bytes

    def consume(self, n: int) -> None:
        self.remaining -= n
        if self.remaining < 0:
            raise HTTPException(status_code=413, detail="O lote excede o tamanho total permitido")


def copy_limited(file: UploadFile, dest: Path, max_bytes: int, budget: ByteBudget) -> int:
    """Copia o upload para disco em blocos (sem guardar em memória), respeitando os limites."""
    size = 0
    with open(dest, "wb") as out:
        while chunk := file.file.read(_CHUNK):
            size += len(chunk)
            if size > max_bytes:
                raise HTTPException(
                    status_code=413,
                    detail=f"Arquivo {file.filename!r} excede o limite de "
                           f"{max_bytes // (1024 * 1024)} MB")
            budget.consume(len(chunk))
            out.write(chunk)
    return size
