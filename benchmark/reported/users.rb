class UsersController < ApplicationController

  def update
    user = User.find(params[:id])  # VULN: noauth

    user.update(params[:user])  # VULN: massassign

    render json: user
  end

end
