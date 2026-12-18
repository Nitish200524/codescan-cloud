<?php

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    $filename = $_FILES["file"]["name"];

    $destination = "uploads/" . $filename;

    move_uploaded_file(  // VULN: upload, path
        $_FILES["file"]["tmp_name"],
        $destination
    );

    echo "Upload successful";
}

?>
