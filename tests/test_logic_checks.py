"""Access-control and business-logic checks, modelled on a real refund endpoint from a client review."""
from codescan import scan_code


def found(code, rule=None, name="t.py"):
    fs = scan_code(code, name)["findings"]
    return [f for f in fs if rule is None or f["rule"] == rule]


REFUND = '''
from fastapi import FastAPI, Depends, HTTPException
app = FastAPI()
@app.post("/api/orders/{id}/refund")
async def refund_order(id: str, req: RefundRequest, user=Depends(auth)):
    order = await Order.find_by_id(id)
    if order.status != "delivered":
        raise HTTPException(status_code=400, detail="Not eligible")
    amount = req.amount or order.total
    await Wallet.credit(user.id, amount)
    order.status = "refunded"
    await order.save()
    return {"ok": True}
'''


def test_refund_endpoint_gets_all_three_logic_findings_at_the_right_lines():
    fs = {f["rule"]: f for f in found(REFUND)}
    assert fs["bola"]["line"] == 6 and fs["bola"]["confidence"] == "high"
    assert fs["amount"]["line"] == 10
    assert fs["race"]["line"] == 10
    assert "order.status" in fs["race"]["detail"]
    assert fs["bola"]["fixed_code"] and "user" in fs["bola"]["fixed_code"]


def test_ownership_check_removes_the_idor():
    code = REFUND.replace('    if order.status', '    if order.user_id != user.id:\n        raise HTTPException(status_code=404)\n    if order.status')
    assert not found(code, "bola")


def test_bounds_check_removes_the_amount_finding():
    code = REFUND.replace("    await Wallet.credit", "    if amount <= 0 or amount > order.total:\n        raise HTTPException(status_code=400)\n    await Wallet.credit")
    assert not found(code, "amount")


def test_atomic_update_removes_the_race():
    code = REFUND.replace('    order.status = "refunded"\n    await order.save()\n', '').replace(
        '    if order.status != "delivered":',
        '    won = await Order.update_one({"_id": id, "status": "delivered"}, {"$set": {"status": "refunded"}})\n    if won.modified_count != 1:')
    assert not found(code, "race")


def test_pydantic_bound_on_the_model_counts_as_validation():
    code = REFUND.replace("req: RefundRequest", "req: Capped") + '''
class Capped(BaseModel):
    amount: float = Field(gt=0, le=500)
'''
    assert not found(code, "amount")


def test_unauthenticated_mutation_is_reported():
    code = '''
@app.delete("/posts/{pid}")
async def drop(pid: str):
    post = await Post.find_by_id(pid)
    await post.delete()
'''
    assert found(code, "noauth")


def test_login_style_routes_are_not_called_unauthenticated():
    code = '''
@app.post("/login/{uid}")
async def login(uid: str):
    user = await User.find_by_id(uid)
    return user
'''
    assert not found(code, "noauth")


def test_read_of_non_owned_looking_record_is_not_called_idor():
    code = '''
@app.get("/plans/{pid}")
async def plan(pid: str, user=Depends(auth)):
    return await Plan.find_by_id(pid)
'''
    assert not found(code, "bola")


def test_admin_gate_removes_the_idor():
    code = '''
@app.get("/o/{oid}")
async def read(oid: str, user=Depends(auth)):
    if not user.is_admin:
        raise HTTPException(status_code=403)
    return await Order.find_by_id(oid)
'''
    assert not found(code, "bola")


def test_same_logic_found_in_every_other_language():
    expect = {
        "orders_api.js": {"bola", "amount", "race"},
        "OrderController.java": {"bola", "amount", "race"},
        "OrderController.php": {"bola", "amount", "race"},
        "orders_controller.rb": {"bola", "amount", "race"},
        "OrdersController.cs": {"bola", "amount", "race"},
    }
    for name, want in expect.items():
        code = open(f"examples/{name}", encoding="utf8").read()
        got = {f["rule"] for f in scan_code(code, name)["findings"]}
        assert want <= got, (name, want - got)
