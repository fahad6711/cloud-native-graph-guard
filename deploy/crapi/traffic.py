"""Normal crAPI usage, for Graph Guard's baseline ("train") period.

Signs up a few users, onboards each one's vehicle, then loops doing the things a real customer does:
view the dashboard, list and locate *their own* vehicle, read and write community posts, browse the
shop. No X-GG-Attack header is ever set, so every line it produces is benign ground truth.

    python deploy/crapi/traffic.py --users 5 --minutes 3

Run it before attack.py so the baseline is clean.
"""

from __future__ import annotations

import argparse
import random
import time

import crapi_client as cc


def setup(n_users: int) -> list[cc.User]:
    users = cc.make_users(n_users)
    for u in users:
        u.signup()
        u.login()
        v = u.onboard_vehicle()
        print(f"  {u.email}: {'vehicle ' + str(v.get('uuid', v.get('id'))) if v else 'no vehicle'}")
    return users


def normal_round(u: cc.User) -> None:
    """One customer's normal activity for this tick."""
    u.call("GET", "/identity/api/v2/user/dashboard")
    u.list_vehicles()
    for v in u.vehicles:
        vid = v.get("uuid") or v.get("id")
        if vid:
            u.call("GET", f"/identity/api/v2/vehicle/{vid}/location")
    u.call("GET", "/community/api/v2/community/posts/recent", params={"limit": 10, "offset": 0})
    if random.random() < 0.3:
        u.call("POST", "/community/api/v2/community/posts",
               json={"title": "Nice ride", "content": random.choice(
                   ["Smooth service today.", "Great mileage.", "Loving the new dashboard."])})
    if random.random() < 0.5:
        u.call("GET", "/workshop/api/shop/products")
    if random.random() < 0.2:
        u.call("GET", "/workshop/api/mechanic/service_requests")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--users", type=int, default=5)
    ap.add_argument("--minutes", type=float, default=3.0, help="how long to drive normal traffic")
    ap.add_argument("--delay", type=float, default=1.0, help="seconds between rounds")
    args = ap.parse_args()

    cc.wait_until_up()
    print(f"setting up {args.users} users ...")
    users = setup(args.users)
    print(f"driving normal traffic for {args.minutes} min (base {cc.BASE}) ...")
    end = time.time() + args.minutes * 60
    rounds = 0
    while time.time() < end:
        for u in users:
            try:
                normal_round(u)
            except Exception as exc:    # one user hiccup must not stop the baseline
                print(f"  {u.email}: {exc}")
        rounds += 1
        print(f"  round {rounds} done", end="\r")
        time.sleep(args.delay)
    print(f"\nnormal traffic done: {rounds} rounds, {len(users)} users")


if __name__ == "__main__":
    main()
