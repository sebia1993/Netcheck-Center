"""Internal compatibility for legacy flat cluster result tables."""
def cluster_groups(clusters):
    # A group name is free text. Only a flat command result (including a
    # missing/None legacy reply), not the presence of a label, denotes the
    # historical single-cluster shape.
    if clusters and any(key in clusters and not isinstance(clusters[key],dict)
                        for key in ("membership","load")):
        return {"":clusters}
    return clusters or {}
