"""Print "name reference image_id" for each image of a release manifest (verify_deploy.sh).
A digest entry gives REGISTRY/NAME@DIGEST; anything else (a tag) is printed as a tag
reference, which the gate refuses. Exit 1 on an unreadable manifest."""
import json
import sys

d = json.load(open(sys.argv[1]))
images = d.get("images") or {}
if not images:
    sys.exit(1)
for name, i in sorted(images.items()):
    if i.get("digest"):
        ref = f"{d['registry']}/{name}@{i['digest']}"
    else:
        ref = f"{d['registry']}/{name}:{i.get('tag', 'latest')}"
    print(name, ref, i.get("image_id", "-"))
