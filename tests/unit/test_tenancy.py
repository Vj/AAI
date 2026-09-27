import pytest

from aai.core.tenancy import TenantContext, TenantError, qdrant_tenant_filter


def test_empty_client_rejected():
    with pytest.raises(TenantError):
        TenantContext(client_id="  ").require()


def test_filter_contains_client_and_domain():
    pytest.importorskip("qdrant_client")
    f = qdrant_tenant_filter(TenantContext(client_id="acme"), "vapt")
    keys = {c.key: c.match.value for c in f.must}
    assert keys == {"client_id": "acme", "domain": "vapt"}


def test_filter_requires_domain():
    pytest.importorskip("qdrant_client")
    with pytest.raises(TenantError):
        qdrant_tenant_filter(TenantContext(client_id="acme"), "")
