"""Tolerância a um defeito de certificados reais que o asn1crypto não aceita.

A extensão ocsp-nocheck deve conter um NULL; há certificados da ICP-Brasil (ex.: emitidos pela
AC Notarial RFB G4) com o valor vazio. Sem isto, um único certificado desses embutido no PDF
derruba a validação da assinatura inteira. Os bytes do certificado não são alterados.
"""
from asn1crypto import core

_original_parse = core.ParsableOctetString.parse


def _parse(self, spec=None, spec_params=None):
    if spec is core.Null and not self.contents:
        self._parsed = (core.Null(), spec, spec_params)
        return self._parsed[0]
    return _original_parse(self, spec=spec, spec_params=spec_params)


core.ParsableOctetString.parse = _parse
