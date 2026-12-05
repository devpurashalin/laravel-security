<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('security_quarantine_capacity', function (Blueprint $table) {
            $table->string('scope', 64)->primary();
            $table->unsignedInteger('records')->default(0);
            $table->unsignedBigInteger('bytes')->default(0);
        });
        Schema::create('security_quarantine', function (Blueprint $table) {
            $table->string('id', 32)->primary();
            $table->string('scope', 64);
            $table->string('tenant_key', 64);
            $table->string('state', 20)->default('pending');
            $table->boolean('ready')->default(false);
            $table->unsignedBigInteger('revision')->default(0);
            $table->unsignedBigInteger('bytes');
            $table->unsignedBigInteger('stored_bytes');
            $table->string('fingerprint', 64)->nullable();
            $table->text('wrapped_key');
            $table->text('metadata');
            $table->text('receipt')->nullable();
            $table->string('lease_owner', 64)->nullable();
            $table->unsignedBigInteger('lease_until')->default(0);
            $table->unsignedBigInteger('expires');
            $table->unsignedBigInteger('releases')->default(0);
            $table->timestamps();
            $table->index(['scope', 'tenant_key', 'state', 'created_at'], 'security_quarantine_tenant_state');
            $table->index(['scope', 'expires'], 'security_quarantine_expiry');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('security_quarantine');
        Schema::dropIfExists('security_quarantine_capacity');
    }
};
