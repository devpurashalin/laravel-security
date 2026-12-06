<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        // Legacy rows remain unassigned: a shared database cannot infer their owner.
        foreach (['security_incidents', 'security_incident_occurrences'] as $table) {
            Schema::table($table, function (Blueprint $t) {
                $t->string('application_scope', 64)->nullable()->index();
            });
        }
        Schema::table('security_incidents', function (Blueprint $t) {
            $t->unsignedBigInteger('revision')->default(0);
            $t->string('assignee', 128)->nullable();
        });
        Schema::create('security_incident_history', function (Blueprint $t) {
            $t->id();
            $t->string('incident_id', 64);
            $t->string('application_scope', 64)->index();
            $t->unsignedBigInteger('revision');
            $t->string('actor', 64);
            $t->string('status', 20);
            $t->text('details');
            $t->timestamp('created_at')->index();
            $t->unique(['incident_id', 'revision']);
            $t->foreign('incident_id')->references('id')->on('security_incidents')->cascadeOnDelete();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('security_incident_history');
        Schema::table('security_incidents', function (Blueprint $t) {
            $t->dropColumn(['revision', 'assignee']);
        });
        foreach (['security_incident_occurrences', 'security_incidents'] as $table) {
            Schema::table($table, function (Blueprint $t) {
                $t->dropIndex(['application_scope']);
                $t->dropColumn('application_scope');
            });
        }
    }
};
