class OrdersController < ApplicationController
  before_action :authenticate_user!

  def refund
    order = Order.find(params[:id])
    return render(json: { error: 'Not eligible' }, status: 400) unless order.status == 'delivered'
    amount = params[:amount] || order.total
    Wallet.credit(current_user.id, amount)
    order.update(status: 'refunded')
    render json: { ok: true }
  end

  def search
    @orders = Order.where("note LIKE '%#{params[:q]}%'")
    system("grep #{params[:q]} /var/log/orders.log")
  end
end
