"""Optional, metadata-driven ARM64 Ubuntu dependency acquisition."""
import gzip
import lzma
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import tempfile
import urllib.request

from aot import __version__
from aot.macho import file_hash


class UbuntuDependencies:
    USER_AGENT = f'machso/{__version__} (+https://github.com/kevmo314/machso)'

    def __init__(self, cache, keyring='/usr/share/keyrings/ubuntu-archive-keyring.gpg',
                 mirror=None, user_agent=USER_AGENT, architecture='arm64'):
        # The current libc lowering profile targets Noble's glibc 2.39.
        self.cache = Path(cache).resolve()
        self.keyring = Path(keyring)
        self.architecture = 'amd64' if architecture in ('x86_64', 'amd64') else 'arm64'
        default_mirror = ('https://archive.ubuntu.com/ubuntu/' if self.architecture == 'amd64'
                          else 'https://ports.ubuntu.com/ubuntu-ports/')
        self.mirror = (mirror or default_mirror).rstrip('/')+'/'
        self.user_agent = user_agent
        self.hashes = None
        self.records = {}
        self._contents_map = None
        self._packages_by_component = {}

    def download(self, relative, digest=None):
        path = PurePosixPath(relative)
        if path.is_absolute() or '..' in path.parts:
            raise ValueError(f'invalid archive path: {relative}')
        output = self.cache/path
        if not output.is_file():
            output.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as target:
                temporary = Path(target.name)
                try:
                    request = urllib.request.Request(self.mirror+relative,
                                                     headers={'User-Agent': self.user_agent})
                    with urllib.request.urlopen(request, timeout=60) as response:
                        for chunk in iter(lambda: response.read(1024*1024), b''):
                            target.write(chunk)
                    target.flush()
                    if digest and file_hash(temporary) != digest:
                        raise ValueError(f'archive SHA256 mismatch: {relative}')
                    temporary.replace(output)
                finally:
                    temporary.unlink(missing_ok=True)
        if digest and file_hash(output) != digest:
            raise ValueError(f'cached archive SHA256 mismatch: {relative}')
        return output

    def release(self):
        if self.hashes is not None:
            return
        if not self.keyring.is_file():
            raise ValueError('Ubuntu acquisition requires the Ubuntu archive keyring; supply --ubuntu-keyring')
        release = self.download('dists/noble/Release')
        signature = self.download('dists/noble/Release.gpg')
        result = subprocess.run(['gpgv', '--keyring', str(self.keyring), str(signature), str(release)],
                                text=True, capture_output=True)
        if result.returncode:
            raise ValueError('Ubuntu Release signature verification failed: '+result.stderr)
        hashes, in_sha256 = {}, False
        for line in release.read_text().splitlines():
            if not line.startswith(' '):
                in_sha256 = line == 'SHA256:'
            elif in_sha256:
                digest, _, relative = line.split()
                hashes[relative] = digest
        if not hashes:
            raise ValueError('Ubuntu Release has no SHA256 index')
        self.hashes = hashes

    def index(self, relative):
        self.release()
        if relative not in self.hashes:
            raise ValueError(f'index absent from signed Ubuntu Release: {relative}')
        return self.download('dists/noble/'+relative, self.hashes[relative])

    def _lib_prefixes(self):
        triple = 'x86_64-linux-gnu' if self.architecture == 'amd64' else 'aarch64-linux-gnu'
        return (f'usr/lib/{triple}/', f'lib/{triple}/')

    def package_for(self, name):
        if self._contents_map is None:
            prefixes = self._lib_prefixes()
            mapping = {}
            with gzip.open(self.index(f'Contents-{self.architecture}.gz'), 'rt') as contents:
                for line in contents:
                    if not line.startswith(prefixes):
                        continue
                    fields = line.rsplit(None, 1)
                    if len(fields) != 2:
                        continue
                    soname = fields[0].rsplit('/', 1)[-1]
                    if '/' in fields[0][len(prefixes[0]) if fields[0].startswith(prefixes[0]) else len(prefixes[1]):]:
                        continue
                    mapping.setdefault(soname, set()).update(
                        p.rsplit('/', 1)[-1] for p in fields[1].split(','))
            self._contents_map = mapping
        candidates = self._contents_map.get(name, set())
        if len(candidates) != 1:
            raise ValueError(f'{name}: missing or ambiguous Ubuntu package providers: {sorted(candidates)}')
        return next(iter(candidates))

    def package_record(self, package):
        keep = ('Package', 'Version', 'Architecture', 'Filename', 'SHA256')
        for component in ('main', 'universe', 'restricted', 'multiverse'):
            records = self._packages_by_component.get(component)
            if records is None:
                records = {}
                with lzma.open(self.index(f'{component}/binary-{self.architecture}/Packages.xz'), 'rt') as index:
                    record = {}
                    # Also accept a final stanza without a trailing blank line.
                    for line in index:
                        if not line.strip():
                            if 'Package' in record:
                                records.setdefault(record['Package'], record)
                            record = {}
                        elif not line[0].isspace() and ':' in line:
                            key, value = line.split(':', 1)
                            if key in keep:
                                record[key] = value.strip()
                    if 'Package' in record:
                        records.setdefault(record['Package'], record)
                self._packages_by_component[component] = records
            if package in records:
                return records[package]
        raise ValueError(f'{package}: absent from {self.architecture} Ubuntu package indexes')

    def find(self, name, machine):
        expected_machine = 62 if self.architecture == 'amd64' else 183
        if machine != expected_machine or '/' in name:
            raise ValueError(f'Ubuntu acquisition supports {self.architecture} SONAME dependencies')
        package = self.package_for(name)
        record = self.package_record(package)
        if record.get('Architecture') not in (self.architecture, 'all'):
            raise ValueError(f'{package}: wrong package architecture')
        archive = self.download(record['Filename'], record['SHA256'])
        destination = self.cache/'extracted'/record['SHA256']
        if not destination.is_dir():
            if not hasattr(tarfile, 'data_filter'):
                raise ValueError('Ubuntu acquisition requires Python with tarfile data filtering (3.10.13 or newer)')
            destination.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=destination.parent) as temporary:
                with subprocess.Popen(['dpkg-deb', '--fsys-tarfile', str(archive)], stdout=subprocess.PIPE) as process:
                    try:
                        with tarfile.open(fileobj=process.stdout, mode='r|') as contents:
                            contents.extractall(temporary, filter='data')
                        # Drain trailing tar padding before waiting on the
                        # producer, which may otherwise block on a full pipe.
                        for chunk in iter(lambda: process.stdout.read(1024*1024), b''):
                            pass
                    except BaseException:
                        process.kill()
                        raise
                    if process.wait():
                        raise ValueError(f'{package}: could not extract package payload')
                Path(temporary).rename(destination)
        triple = 'x86_64-linux-gnu' if self.architecture == 'amd64' else 'aarch64-linux-gnu'
        library = next((destination/path/name for path in (f'usr/lib/{triple}', f'lib/{triple}')
                        if (destination/path/name).is_file()), None)
        if library is None:
            raise ValueError(f'{package}: package does not provide {name}')
        self.records[name] = {'soname': name, 'package': package, 'version': record['Version'],
                              'sha256': record['SHA256'], 'url': self.mirror+record['Filename'],
                              'release_sha256': file_hash(self.cache/'dists/noble/Release')}
        return library.resolve()

    def report(self):
        return list(self.records.values())
