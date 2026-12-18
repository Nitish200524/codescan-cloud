# Benchmark corpus (Ruby / Rails). A line ending in a VULN marker comment must be reported with that rule on that line.
class OrdersController < ApplicationController
  before_action :authenticate_user!

  def search
    Order.where("note LIKE '%#{params[:q]}%'") # VULN: sql
  end

  def search_safe
    Order.where("note LIKE ?", "%#{params[:q]}%")
    Order.where(note: params[:q])
  end

  def run
    system("grep #{params[:q]} /var/log/app.log") # VULN: cmd
  end

  def run_safe
    system("grep", params[:q], "/var/log/app.log")
  end

  def calc
    eval(params[:expr]) # VULN: eval
  end

  def load
    Marshal.load(params[:blob]) # VULN: pickle
  end

  def download
    send_file "/srv/files/#{params[:f]}" # VULN: path
  end

  def go
    redirect_to params[:next] # VULN: redirect
  end

  def show_html
    render html: params[:body].html_safe # VULN: xss
  end

  def refund
    order = Order.find(params[:id]) # VULN: bola
    return render(json: { error: 'no' }, status: 400) unless order.status == 'delivered'
    amount = params[:amount] || order.total
    Wallet.credit(current_user.id, amount) # VULN: amount, race
    order.update(status: 'refunded')
    render json: { ok: true }
  end

  def refund_safe
    order = current_user.orders.find(params[:id])
    amount = params[:amount].to_d
    return head(400) unless amount.positive? && amount <= order.total
    updated = Order.where(id: order.id, status: 'delivered').update_all(status: 'refunded')
    return head(409) unless updated == 1
    Wallet.credit(current_user.id, amount)
  end

  def make_user
    User.create(params[:user]) # VULN: massassign
  end

  def make_user_safe
    User.create(params.require(:user).permit(:name, :email))
  end
end

def weak
  Digest::MD5.hexdigest("x") # VULN: hash
end

def tls
  http.verify_mode = OpenSSL::SSL::VERIFY_NONE # VULN: tls
end

API_PASSWORD = "prod-password-4321" # VULN: secret
