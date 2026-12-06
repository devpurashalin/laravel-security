<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('security_incidents', function (Blueprint $t) {
            $t->unsignedTinyInteger('findings_index_version')->default(0);
        });
        Schema::create('security_incident_findings', function (Blueprint $t) {
            $t->string('id', 64)->primary();
            $t->string('incident_id', 64)->index();
            $t->string('rule_id', 128);
            $t->string('category', 64)->index();
            $t->string('severity', 16)->index();
            $t->unsignedSmallInteger('score');
            $t->double('confidence');
            $t->string('component', 64);
            $t->foreign('incident_id')->references('id')->on('security_incidents')->cascadeOnDelete();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('security_incident_findings');
        Schema::table('security_incidents', function (Blueprint $t) {
            $t->dropColumn('findings_index_version');
        });
    }
};
