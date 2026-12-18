"""Refund endpoint modelled on a real client review: it looks fine and has four logic flaws."""
from fastapi import FastAPI, Depends, HTTPException
from pydantic import BaseModel

app = FastAPI()


class RefundRequest(BaseModel):
    amount: float | None = None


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
