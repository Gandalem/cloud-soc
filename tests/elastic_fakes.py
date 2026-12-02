"""Test-only Elasticsearch response helpers; synthetic data, no network."""

from copy import deepcopy

from elasticsearch import NotFoundError


def mget_reply(hit, found=True):
    """Single-item _mget response; Elasticsearch echoes the exact _index/_id with found."""
    return {"docs": [{**deepcopy(hit), "found": found}]}


def serve_mget_from_get(client):
    """Answer exact single-document _mget calls from an existing fake get() fixture.

    Older fixtures describe documents through get(); production code now posts the
    source allowlist in an _mget body. Missing documents become found=false items.
    Fixture hits without locators inherit the requested index/id; a substituted
    locator in the fixture is preserved so mismatch checks still apply.
    """
    def mget(*, index, docs):
        rows = []
        for doc in docs:
            try:
                hit = client.get(index=index, id=doc["_id"], source_includes=doc["_source"])
            except NotFoundError:
                rows.append({"_index": index, "_id": doc["_id"], "found": False})
                continue
            hit = getattr(hit, "body", hit)
            rows.append({"_index": index, "_id": doc["_id"], **deepcopy(hit), "found": True})
        return {"docs": rows}
    client.mget.side_effect = mget
    return client
