"""コンプライアンスの再検査（API の応答のあとに走る）を、テストから待つ道具"""
import time

from app.services import compliance_jobs


def wait_checks(c, headers, rule_ids, timeout: float = 60.0) -> dict:
    """指定したルールの再検査（check.state）が idle になるまで待ち、そのときのルールの一覧（id → ルール）を返す

    待つのは自分が作ったルールだけにする（DB はテストのファイル間で共有されるので、ほかのテストのルールの状態に
    引きずられないように）。時間を決め打ちで待たず、状態を見て待つ（遅い環境でも不安定にならないように）
    """
    want = set(rule_ids)
    end = time.monotonic() + timeout
    while True:
        r = c.get("/api/compliance/rules", headers=headers)
        assert r.status_code == 200, r.text
        rules = {x["id"]: x for x in r.json()}
        busy = [x for rid, x in rules.items() if rid in want and x["check"]["state"] != "idle"]
        if not busy:
            return rules
        if time.monotonic() > end:
            raise AssertionError(f"再検査が終わりません: {[(x['name'], x['check']) for x in busy]}")
        time.sleep(0.05)


def settle(c, timeout: float = 60.0) -> None:
    """TestClient のループの実行役が、予約を探し終えて止まるまで待つ（状態が idle に見えたあとも、実行役が次の
    予約を探している間に DB を書き換えると取り合いになるため。TestClient を閉じる前にも使う）"""
    c.portal.call(compliance_jobs.drain, timeout)
