<?php
if ($_GET['admin'] == '1') {  // VULN: authzbypass
    echo "secret admin area";
}
$isAdmin = $_COOKIE['is_admin'];
if ($isAdmin === 'yes') {  // VULN: authzbypass
    echo "welcome";
}
