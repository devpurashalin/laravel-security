<?php

use DevpuraShalin\Security\Http\DashboardController;
use DevpuraShalin\Security\Http\IncidentExportController;
use Illuminate\Support\Facades\Route;

Route::prefix(config('security.dashboard.prefix'))->middleware(config('security.dashboard.middleware'))->group(function () {
    Route::get('/', [DashboardController::class, 'index'])->name('security.dashboard');
    Route::get('/assets/security.css', [DashboardController::class, 'stylesheet'])->name('security.stylesheet');
    Route::get('/export', [DashboardController::class, 'export'])->name('security.export');
    Route::post('/incidents/{id}', [DashboardController::class, 'update'])->name('security.incidents.update');
    Route::post('/exports', [IncidentExportController::class, 'request'])->name('security.exports.request');
    Route::get('/exports/{id}', [IncidentExportController::class, 'show'])->where('id', '[a-f0-9]{32}')->name('security.exports.show');
    Route::get('/exports/{id}/download', [IncidentExportController::class, 'download'])->where('id', '[a-f0-9]{32}')->name('security.exports.download');
    Route::post('/exports/{id}/remove', [IncidentExportController::class, 'remove'])->where('id', '[a-f0-9]{32}')->name('security.exports.remove');
});
