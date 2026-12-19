"""Check feasibility and maximality independently of the producer."""
class Component:
    def validate(self, request):
        n = request["finding"]["values"]["pairs"]
        a, b = request["inputs"]["books"], request["inputs"]["stands"]
        return dict(binding=request["binding"], supported=(
            0 <= n <= a and n <= b and (a == n or b == n)))
