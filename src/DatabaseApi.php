<?php

declare(strict_types=1);

namespace VPNDetection;

use VPNDetection\Internal\Model\DatabaseFormat as WireFormat;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Utils;
use InvalidArgumentException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamInterface;
use RuntimeException;
use Throwable;
use VPNDetection\Internal\Api\DatabaseApi as WireDatabaseApi;
use VPNDetection\Internal\Model\DatabaseChecksumsResponse;
use VPNDetection\Internal\Model\DatabaseList;
use VPNDetection\Internal\Model\DatabaseMetadata as WireDatabaseMetadata;
use VPNDetection\Internal\Model\DownloadList;

/**
 * The dataset downloads. Every organization can download Tor IP, Relay IP and Relay Provider from
 * the start, and the others need a license. `list` answers every database, and each one's
 * `standing` says whether yours holds a license to it.
 *
 * Reached as `$client->database`.
 */
final class DatabaseApi
{
    // One chunk of a transfer, and therefore the ceiling on what a download of
    // any size costs in memory.
    private const CHUNK_BYTES = 1024 * 1024;

    /**
     * A URL with a query, its first group all of it but the query, which runs to a space or a quote:
     * a `'` or a `)` may be part of it, bar the `): ` that closes PHP's `fopen(...)`.
     */

    public function __construct(
        private readonly WireDatabaseApi $api,
        private readonly Transport $transport,
        private readonly ?string $userAgent = null,
    ) {
    }

    /**
     * @return list<Database>
     * @throws VPNDetectionException
     */
    public function list(): array
    {
        return $this->transport->read(
            $this->api->listDatabasesRequest(),
            static fn (ResponseInterface $r): array => array_map(
                Database::fromWire(...),
                self::model($r, DatabaseList::class)->getDatabases(),
            ),
        );
    }

    /** @throws VPNDetectionException */
    public function metadata(string $id): DatabaseMetadata
    {
        return $this->transport->read(
            $this->api->databaseMetadataRequest($id),
            static fn (ResponseInterface $r): DatabaseMetadata
                => DatabaseMetadata::fromWire(self::model($r, WireDatabaseMetadata::class)),
        );
    }

    /**
     * The digests for one dataset file.
     *
     * @param string $format `csvgz` or `mmdb`.
     * @throws VPNDetectionException
     */
    public function checksums(string $id, string $format): DbChecksums
    {
        // The digests are nested one level down, under `checksums`. Unwrapping a
        // generated response type rather than a hand-written shape is what keeps
        // the depth honest; reading a top-level `sha256` returns nothing against
        // a perfectly healthy API.
        return $this->transport->read(
            $this->api->databaseChecksumRequest($id, self::format($format)),
            static fn (ResponseInterface $r): DbChecksums
                => DbChecksums::fromWire(self::model($r, DatabaseChecksumsResponse::class)->getChecksums()),
        );
    }

    /**
     * Your organization's recent download attempts, newest first.
     *
     * @return list<Download>
     * @throws VPNDetectionException
     */
    public function downloads(int $limit = 50): array
    {
        return $this->transport->read(
            $this->api->listDownloadsRequest($limit),
            static fn (ResponseInterface $r): array => array_map(
                Download::fromWire(...),
                self::model($r, DownloadList::class)->getDownloads(),
            ),
        );
    }

    /**
     * The time-limited URL for one dataset file.
     *
     * The API answers `302` to object storage. The URL is returned rather than
     * the bytes so the caller decides how to transfer a file that routinely runs
     * to gigabytes; the link authorizes the START of a transfer, so one already
     * running is not interrupted when it lapses.
     *
     * @param string $format `csvgz` or `mmdb`.
     * @param ?string $build One build of the dataset, by the name a
     *   `database.updated` webhook gives it, so the file is the one whose
     *   `sha256` the webhook carries; null, the build that is live. A build is
     *   kept 7 days, and one pruned since is a `BadRequest` with status 410. A
     *   value that is no build's name is an `InvalidArgumentException`, before
     *   any request.
     * @throws VPNDetectionException
     */
    public function downloadUrl(string $id, string $format, ?string $build = null): string
    {
        return $this->transport->read(
            $this->api->downloadDatabaseRequest($id, self::format($format), $build),
            static function (ResponseInterface $r): string {
                $location = $r->getHeaderLine('Location');
                if ($r->getStatusCode() === 302 && self::isWholeUrl($location)) {
                    return $location;
                }
                throw new VPNDetectionException(
                    ErrorKind::ServerError,
                    'expected a redirect to object storage',
                    $r->getStatusCode(),
                );
            },
        );
    }

    /**
     * Download one dataset file, streaming it to `$destination`.
     *
     * `$destination` is either a path to write or a stream resource you opened
     * yourself. A path is written through a neighboring `.part` file and renamed
     * on completion, so a transfer that dies half way leaves no truncated file
     * that reads as a whole dataset; a stream you pass is written as-is and stays
     * yours to close. Nothing larger than one chunk is ever held in memory,
     * whatever the dataset weighs.
     *
     * Returns the number of bytes written.
     *
     * @param string $format `csvgz` or `mmdb`.
     * @param string|resource $destination
     * @param ?string $build One build of the dataset, as `downloadUrl` takes it.
     * @throws VPNDetectionException
     */
    public function download(string $id, string $format, mixed $destination, ?string $build = null): int
    {
        // Checked before the request, so a bad destination costs no quota.
        if (!is_string($destination) && !is_resource($destination)) {
            throw new InvalidArgumentException('destination must be a path or a stream resource');
        }
        $response = $this->fetchDatabaseFile($id, $format, $build);
        if (!is_string($destination)) {
            return self::drain($response, $destination);
        }

        $partial = $destination . '.part';
        $handle = Utils::tryFopen($partial, 'wb');
        try {
            $written = self::drain($response, $handle);
        } catch (Throwable $e) {
            fclose($handle);
            unlink($partial);
            throw $e;
        }
        fclose($handle);
        if (!rename($partial, $destination)) {
            unlink($partial);
            throw new RuntimeException(sprintf('could not move the dataset into place at %s', $destination));
        }
        return $written;
    }

    /**
     * Download one dataset file and hand back its bytes.
     *
     * **This holds the entire file in memory**, and a database can run past a
     * gigabyte, which PHP's `memory_limit` turns into a fatal error rather than
     * mere pressure. Reach for this for a small file that goes straight into a
     * parser, checking its size with `metadata` first; use `download` otherwise.
     *
     * @param string $format `csvgz` or `mmdb`.
     * @param ?string $build One build of the dataset, as `downloadUrl` takes it.
     * @throws VPNDetectionException
     */
    public function downloadBytes(string $id, string $format, ?string $build = null): string
    {
        $response = $this->fetchDatabaseFile($id, $format, $build);
        $body = $response->getBody();
        $bytes = '';
        while (($chunk = self::readChunk($response, $body, strlen($bytes))) !== '') {
            $bytes .= $chunk;
        }
        self::assertWholeTransfer($response, strlen($bytes));
        return $bytes;
    }

    // A link a transfer can start from: `/dl/x`, `//host/x` and `x` are not. Read with parse_url,
    // since Guzzle's Uri gives an http URL with no host the host `localhost`.
    private static function isWholeUrl(#[\SensitiveParameter] string $link): bool
    {
        $parts = parse_url($link);
        return is_array($parts) && in_array(strtolower($parts['scheme'] ?? ''), ['http', 'https'], true)
            && ($parts['host'] ?? '') !== '';
    }

    // Refused here with nothing sent: the generated enum raised a `ValueError` naming itself.
    private static function format(string $format): WireFormat
    {
        return WireFormat::tryFrom($format) ?? throw new VPNDetectionException(
            ErrorKind::BadRequest,
            'unknown database format: use ' . implode(' or ', array_column(WireFormat::cases(), 'value')),
        );
    }

    // Follows the 302 as a SECOND, unauthenticated request: the presigned URL
    // carries its own authorization, so forwarding the API key would hand a
    // credential to a host that has no business holding it.
    private function fetchDatabaseFile(string $id, string $format, ?string $build): ResponseInterface
    {
        $url = $this->downloadUrl($id, $format, $build);
        try {
            return $this->transport->sendStreaming(
                new Request('GET', $url, $this->userAgent === null ? [] : ['User-Agent' => $this->userAgent]),
                'object storage refused the download link',
            );
        } catch (Throwable $e) {
            throw Errors::withoutLink($e);
        }
    }

    /** @param resource $handle */
    private static function drain(#[\SensitiveParameter] ResponseInterface $response, $handle): int
    {
        $body = $response->getBody();
        $written = 0;
        while (true) {
            $chunk = self::readChunk($response, $body, $written);
            if ($chunk === '') {
                break;
            }
            while ($chunk !== '') {
                // A failure writing is the caller's to read: a full disk and a
                // reset socket are different problems, and only one is ours.
                $n = fwrite($handle, $chunk);
                if ($n === false || $n === 0) {
                    throw new RuntimeException('could not write the dataset to the destination');
                }
                $written += $n;
                $chunk = substr($chunk, $n);
            }
        }
        self::assertWholeTransfer($response, $written);
        return $written;
    }

    // Guzzle from 8.3.0 raises a short body itself, as a plain RuntimeException
    // from read(), where earlier releases end it as an EOF for
    // assertWholeTransfer to catch. Either way it is the same retryable failure.
    private static function readChunk(
        #[\SensitiveParameter] ResponseInterface $response,
        #[\SensitiveParameter] StreamInterface $body,
        int $written,
    ): string {
        try {
            return $body->read(self::CHUNK_BYTES);
        } catch (RuntimeException) {
            // Without the cause: its trace holds the stream, and the stream the link.
            throw new VPNDetectionException(
                ErrorKind::Network,
                sprintf('the transfer ended after %d of %s bytes', $written, $response->getHeaderLine('Content-Length')),
                $response->getStatusCode(),
            );
        }
    }

    // A transfer that dies mid-body reaches PHP as a plain EOF, so a short read
    // is silent unless what arrived is checked against what was promised. Node's
    // fetch raises this for itself; here it has to be asserted.
    private static function assertWholeTransfer(
        #[\SensitiveParameter] ResponseInterface $response,
        int $written,
    ): void
    {
        $declared = $response->getHeaderLine('Content-Length');
        if ($declared !== '' && (int) $declared !== $written) {
            throw new VPNDetectionException(
                ErrorKind::Network,
                sprintf('the transfer ended after %d of %s bytes', $written, $declared),
                $response->getStatusCode(),
            );
        }
    }

    /**
     * @template T of object
     * @param class-string<T> $class
     * @return T
     */
    private static function model(ResponseInterface $response, string $class): object
    {
        return Transport::toModel(
            (string) $response->getBody(),
            $class,
            $response->getStatusCode(),
        );
    }
}
