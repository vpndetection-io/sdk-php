<?php

declare(strict_types=1);

// The server behind VPNDetection\Tests\BaseLoginTest: prints its address, writes each request's line
// and every `Authorization` value it carried to the file named, and answers 404.

$server = stream_socket_server('tcp://127.0.0.1:0');
fwrite(STDOUT, stream_socket_get_name($server, false) . "\n");
while ($connection = @stream_socket_accept($server, 30)) {
    $head = '';
    while (!str_contains($head, "\r\n\r\n") && ($line = fgets($connection)) !== false) {
        $head .= $line;
    }
    if (preg_match('/^Content-Length: *(\d+)/mi', $head, $length) === 1) {
        stream_get_contents($connection, (int) $length[1]);
    }
    preg_match('/\A(\S+ [^ ?]+)/', $head, $request);
    preg_match_all('/^Authorization: *([^\r\n]*)/mi', $head, $authorization);
    file_put_contents($argv[1], json_encode([$request[1] ?? '', $authorization[1]]) . "\n", FILE_APPEND);
    fwrite($connection, "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
    fclose($connection);
}
