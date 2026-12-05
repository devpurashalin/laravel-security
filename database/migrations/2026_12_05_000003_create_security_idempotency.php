<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('security_idempotency_capacity', function (Blueprint $table) {
            $table->unsignedSmallInteger('id')->primary();
            $table->unsignedInteger('records')->default(0);
        });
        DB::table('security_idempotency_capacity')->insert(['id' => 1, 'records' => 0]);
        Schema::create('security_idempotency', function (Blueprint $table) {
            $table->string('id', 64)->primary();
            $table->string('request_hash', 64);
            $table->string('owner', 32);
            $table->string('state', 12);
            $table->unsignedSmallInteger('response_status')->nullable();
            $table->unsignedBigInteger('expires');
            $table->index(['state', 'expires']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('security_idempotency');
        Schema::dropIfExists('security_idempotency_capacity');
    }
};
