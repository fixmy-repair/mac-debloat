"""Compare observed fingerprint records, reporting names rather than values."""
def compare_records(left, right):
    def index(records):
        result = {}
        for record in records:
            path = record["relativePath"]
            if path in result:
                raise ValueError("Duplicate fingerprint path")
            result[path] = record
        return result

    a, b = index(left), index(right)
    changes = []
    for path in sorted(a.keys() | b.keys()):
        if path not in a or path not in b:
            changes.append({"relativePath": path,
                            "change": "added" if path not in a else "removed"})
            continue
        fields = sorted(k for k in a[path].keys() | b[path].keys()
                        if k not in a[path] or k not in b[path]
                        or a[path][k] != b[path][k])
        if not fields:
            continue
        change = {"relativePath": path, "change": "modified", "fields": fields}
        if "extendedAttributes" in fields:
            x = a[path].get("extendedAttributes", {})
            y = b[path].get("extendedAttributes", {})
            change["changedAttributes"] = sorted(
                k for k in x.keys() | y.keys()
                if k not in x or k not in y or x[k] != y[k])
        changes.append(change)
    return changes
