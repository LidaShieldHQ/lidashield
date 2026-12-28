"""Registry of feed adapters. Adding a provider = one module here plus one database row."""

from . import cert_pl

PROVIDERS = {cert_pl.PROVIDER.slug: cert_pl.PROVIDER}
