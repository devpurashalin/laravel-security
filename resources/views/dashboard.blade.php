<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="{{ route('security.stylesheet') }}?v=1">
<title>Security Shield</title>
<main>
<h1>Security Shield incidents</h1>
<p>Only incidents in the current trusted application and tenant context are displayed.</p>
@if($errors->any())
    <div role="alert"><h2>Review the submitted values</h2><ul>@foreach($errors->all() as $error)<li>{{ $error }}</li>@endforeach</ul></div>
@endif
<form method="get" action="{{ route('security.dashboard') }}">
    <label>Status <select name="status"><option value="">All</option>@foreach(['new','under_review','confirmed','false_positive','resolved','archived','open','reviewed'] as $status)<option @selected(request('status') === $status)>{{ $status }}</option>@endforeach</select></label>
    <label>Minimum score <input name="score" type="number" min="0" max="100" value="{{ request('score') }}"></label>
    <label>Category <input name="category" maxlength="64" value="{{ request('category') }}"></label>
    <label>Severity <select name="severity"><option value="">All</option>@foreach(['low','medium','high','critical'] as $severity)<option @selected(request('severity') === $severity)>{{ $severity }}</option>@endforeach</select></label>
    <label>From (UTC) <input name="from" type="date" value="{{ request('from') }}"></label>
    <label>Until (UTC) <input name="until" type="date" value="{{ request('until') }}"></label>
    <label>Incident, rule or correlation identifier <input name="search" maxlength="128" value="{{ request('search') }}"></label>
    <label>Sort <select name="sort">@foreach(['last_seen','first_seen','score','occurrences'] as $sort)<option @selected(request('sort','last_seen') === $sort)>{{ $sort }}</option>@endforeach</select></label>
    <label>Direction <select name="direction">@foreach(['desc','asc'] as $direction)<option @selected(request('direction','desc') === $direction)>{{ $direction }}</option>@endforeach</select></label>
    <button type="submit">Filter</button>
    <a href="{{ route('security.dashboard') }}">Clear filters</a>
</form>
@can(config('security.dashboard.incident_export_gate', 'exportSecurityIncidents'))
    <p><a href="{{ route('security.export',array_merge(request()->query(),['format'=>'json'])) }}">Export JSON (up to 10,000)</a> · <a href="{{ route('security.export',array_merge(request()->query(),['format'=>'csv'])) }}">Export CSV (up to 10,000)</a></p>
    @if(config('security.incidents.exports.enabled') === true)
        <form method="post" action="{{ route('security.exports.request') }}">
            @csrf
            @foreach(\DevpuraShalin\Security\Services\IncidentFilters::validate(request()->query()) as $key => $value)
                @if($value !== null)<input type="hidden" name="{{ $key }}" value="{{ $value }}">@endif
            @endforeach
            <label>Private export format <select name="format"><option value="json">JSON</option><option value="csv">CSV</option></select></label>
            <button type="submit">Queue private export</button>
        </form>
    @endif
@endcan
@forelse($incidents as $incident)
<article>
    <h2>{{ $incident->score }} / {{ $incident->action }}</h2>
    <p>{{ $incident->last_seen }} · {{ $incident->occurrences }} occurrences · {{ $incident->status }} · revision {{ $incident->revision }}</p>
    @if($incident->assignee !== null)<p>Assigned administrator: {{ $incident->assignee }}</p>@endif
    <details><summary>Sanitized details</summary><pre>{{ json_encode(json_decode($incident->payload), JSON_PRETTY_PRINT) }}</pre></details>
    @can(config('security.dashboard.incident_manage_gate', 'manageSecurityIncidents'))
    <form method="post" action="{{ route('security.incidents.update',$incident->id) }}">
        @csrf
        <input type="hidden" name="revision" value="{{ $incident->revision }}">
        <label>Status <select name="status">@foreach(['under_review','confirmed','false_positive','resolved','archived'] as $status)<option @selected($incident->status === $status)>{{ $status }}</option>@endforeach</select></label>
        <label>Resolution <input name="resolution" required maxlength="2000"></label>
        <button type="submit">Save review</button>
    </form>
    @endcan
</article>
@empty
<p>No incidents match these filters.</p>
@endforelse
{{ $incidents->links() }}
</main>
</html>
