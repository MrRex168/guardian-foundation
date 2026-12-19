"""Fictional library resource calculation."""
class Component:
    def analyse(self, request):
        source = request["evidence"]
        available = request["inputs"]
        return dict(profile=request["profile"], trial=request["trial"],
                    source=source["source"], revision=source["version"],
                    schema=request["schema"], uncertainty="medium",
                    values={"pairs": min(available.values())})
