<?php

namespace Farisc0de\PhpFileUploading\Tests\Unit\Security;

use Farisc0de\PhpFileUploading\Security\ClamAvScanner;
use Farisc0de\PhpFileUploading\Security\ScanResult;
use PHPUnit\Framework\TestCase;

class ClamAvScannerTest extends TestCase
{
    private function scanWithServerReply(string $reply): ScanResult
    {
        $code = '$s = stream_socket_server("tcp://127.0.0.1:0"); echo stream_socket_get_name($s, false), "\n";'
            . '$c = stream_socket_accept($s, 10); fgets($c); fwrite($c, $argv[1]); fclose($c);';
        $process = proc_open([PHP_BINARY, '-n', '-r', $code, '--', $reply], [1 => ['pipe', 'w']], $pipes);
        $port = (int)substr(strrchr(trim(fgets($pipes[1])), ':'), 1);

        try {
            return (new ClamAvScanner(null, '127.0.0.1', $port, '', 5))->scan(__FILE__);
        } finally {
            fclose($pipes[1]);
            proc_close($process);
        }
    }

    public function testScansOverTcpWithoutSocketPath(): void
    {
        $this->assertTrue($this->scanWithServerReply('/tmp/file: OK')->isClean());

        $infected = $this->scanWithServerReply('/tmp/file: Eicar-Test-Signature FOUND');
        $this->assertTrue($infected->isInfected());
        $this->assertSame('Eicar-Test-Signature', $infected->getVirusName());
    }

    public function testUnreachableTcpHostReturnsError(): void
    {
        $server = stream_socket_server('tcp://127.0.0.1:0');
        $port = (int)substr(strrchr(stream_socket_get_name($server, false), ':'), 1);
        fclose($server);

        $this->assertTrue((new ClamAvScanner(null, '127.0.0.1', $port, '', 1))->scan(__FILE__)->hasError());
    }
}
