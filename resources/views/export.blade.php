<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="{{ route('security.stylesheet') }}?v=1">
<title>Private incident export · Security Shield</title>
<main>
    <h1>Private incident export</h1>
    <p>Status: {{ $export['state'] }}. Expires: {{ $export['expires_at'] }} UTC.</p>
    @if($export['state'] === 'ready')
        <p>{{ $export['rows'] }} records · {{ $export['bytes'] }} bytes · {{ strtoupper($export['format']) }}</p>
        <a href="{{ route('security.exports.download',$export['id']) }}">Download private export</a>
    @elseif($export['state'] === 'expired')
        <p>This export expired. Remove it and create a new request if the data is still needed.</p>
    @elseif($export['state'] === 'failed')
        <p>The export failed. Review worker diagnostics, remove this request and create another after resolving the cause.</p>
    @else
        <p>A configured queue worker must build this export before it can be downloaded.</p>
        <a href="{{ route('security.exports.show',$export['id']) }}">Refresh status</a>
    @endif
    <form method="post" action="{{ route('security.exports.remove',$export['id']) }}">
        @csrf
        <button type="submit">Remove private export</button>
    </form>
    <a href="{{ route('security.dashboard') }}">Return to incidents</a>
</main>
</html>
