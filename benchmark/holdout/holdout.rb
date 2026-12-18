# Held-out cases (Ruby), written after the rules were tuned.
class ThingsController < ApplicationController
  def lookup
    User.find_by("email = '#{params[:email]}'") # VULN: sql
  end

  def lookup_safe
    User.find_by(email: params[:email])
  end

  def page
    render inline: params[:t] # VULN: ssti
  end

  def read
    File.read(params[:path]) # VULN: path
  end

  def convert
    Open3.capture2e("convert #{params[:f]} out.png") # VULN: cmd
  end
end
