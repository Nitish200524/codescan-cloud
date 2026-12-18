<?php
class ProfileController {
    public function update(Request $request, $id) {
        $user = User::find($id);  // VULN: noauth
        $user->update($request->all());  // VULN: massassign
        return $user;
    }
}
