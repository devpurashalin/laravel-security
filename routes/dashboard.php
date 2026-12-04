<?php

use DevpuraShalin\Security\Http\DashboardController;
use Illuminate\Support\Facades\Route;

Route::prefix(config('security.dashboard.prefix'))->middleware(config('security.dashboard.middleware'))->group(function () {
    Route::get('/', [DashboardController::class, 'index'])->name('security.dashboard');
    Route::get('/export', [DashboardController::class, 'export'])->name('security.export');
    Route::post('/incidents/{id}', [DashboardController::class, 'update'])->name('security.incidents.update');
});
