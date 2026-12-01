%% Wire tests for the replies to a refused AUTH: an explicit
%% `{error, Message, State}' from `handle_AUTH/4' is sent as the reply when it
%% is a well-formed failure line and its callback state is kept; anything else
%% gets the default `535'. This module is also the session callback module.
-module(gen_smtp_auth_reply_test).

-behaviour(gen_smtp_server_session).

-include_lib("eunit/include/eunit.hrl").

-export([
    init/4,
    handle_HELO/2,
    handle_EHLO/3,
    handle_MAIL/2,
    handle_MAIL_extension/2,
    handle_RCPT/2,
    handle_RCPT_extension/2,
    handle_DATA/4,
    handle_RSET/1,
    handle_VRFY/2,
    handle_other/3,
    handle_AUTH/4,
    handle_STARTTLS/1,
    code_change/3,
    terminate/2
]).

-define(PORT, 9877).

%% ---------------------------------------------------------------------------
%% Session callbacks
%% ---------------------------------------------------------------------------

init(Hostname, _SessionCount, _Peer, _Options) ->
    {ok, ["220 ", Hostname, " ESMTP auth-reply-test"], #{refusals => 0, authed => false}}.

handle_HELO(_Hostname, State) -> {ok, State}.

handle_EHLO(_Hostname, Extensions, State) -> {ok, [{"AUTH", "PLAIN LOGIN"} | Extensions], State}.

handle_MAIL(_From, #{authed := true} = State) -> {ok, State};
handle_MAIL(_From, State) -> {error, "530 5.7.0 Authentication required", State}.

handle_MAIL_extension(_Extension, _State) -> error.

handle_RCPT(_To, State) -> {ok, State}.

handle_RCPT_extension(_Extension, _State) -> error.

handle_DATA(_From, _To, _Data, State) -> {ok, "1", State}.

handle_RSET(State) -> State.

handle_VRFY(_Address, State) -> {error, "252 VRFY disabled", State}.

%% XSTATE reports the callback state, so a test can see whether it was kept.
handle_other(<<"XSTATE">>, _Args, #{refusals := N, authed := Authed} = State) ->
    {io_lib:format("250 refusals=~b authed=~s", [N, Authed]), State};
handle_other(Verb, _Args, State) ->
    {["500 Error: command not recognized : '", Verb, "'"], State}.

handle_AUTH(_Type, <<"good">>, <<"pw">>, State) ->
    {ok, State#{authed := true}};
handle_AUTH(_Type, <<"temp">>, _Password, State) ->
    {error, "454 4.7.0 Try again later", refused(State)};
handle_AUTH(_Type, <<"iodata">>, _Password, State) ->
    {error, [<<"538 5.7.11">>, " Encryption ", ["required"]], refused(State)};
handle_AUTH(_Type, <<"bare">>, _Password, State) ->
    {error, <<"454">>, refused(State)};
handle_AUTH(_Type, <<"multiline">>, _Password, State) ->
    {error, "454 4.7.0 Try again\r\n250 ok", refused(State)};
handle_AUTH(_Type, <<"success-code">>, _Password, State) ->
    {error, "235 not really", refused(State)};
handle_AUTH(_Type, <<"no-space">>, _Password, State) ->
    {error, "454x", refused(State)};
handle_AUTH(_Type, <<"too-long">>, _Password, State) ->
    {error, ["454 ", lists:duplicate(507, $x)], refused(State)};
handle_AUTH(_Type, <<"not-iodata">>, _Password, State) ->
    {error, not_iodata, refused(State)};
handle_AUTH(_Type, <<"plain-error">>, _Password, _State) ->
    error;
handle_AUTH(_Type, _Username, _Password, State) ->
    {error, "535 5.7.8 Authentication credentials invalid", refused(State)}.

handle_STARTTLS(State) -> State.

code_change(_OldVsn, State, _Extra) -> {ok, State}.

terminate(Reason, State) -> {ok, Reason, State}.

refused(#{refusals := N} = State) -> State#{refusals := N + 1}.

%% ---------------------------------------------------------------------------
%% Tests
%% ---------------------------------------------------------------------------

auth_reply_test_() ->
    {foreach, local,
        fun() ->
            application:ensure_all_started(gen_smtp),
            {ok, _} = gen_smtp_server:start(?MODULE, [{domain, "localhost"}, {port, ?PORT}]),
            Sock = connect(),
            Sock
        end,
        fun(Sock) ->
            gen_tcp:close(Sock),
            gen_smtp_server:stop(gen_smtp_server),
            timer:sleep(10)
        end,
        [
            fun(Sock) ->
                {"an explicit temporary refusal is sent as is and keeps the callback state", fun() ->
                    ?assertEqual("454 4.7.0 Try again later", auth_plain(Sock, "temp", "pw")),
                    ?assertEqual("250 refusals=1 authed=false", cmd(Sock, "XSTATE")),
                    ?assertEqual("530 5.7.0 Authentication required", cmd(Sock, "MAIL FROM:<a@example.com>"))
                end}
            end,
            fun(Sock) ->
                {"an explicit iodata reply is sent as is", fun() ->
                    ?assertEqual("538 5.7.11 Encryption required", auth_plain(Sock, "iodata", "pw")),
                    ?assertEqual("454", auth_plain(Sock, "bare", "pw")),
                    ?assertEqual("250 refusals=2 authed=false", cmd(Sock, "XSTATE"))
                end}
            end,
            fun(Sock) ->
                {"an explicit refusal over AUTH LOGIN is sent as is", fun() ->
                    ?assertEqual("334 VXNlcm5hbWU6", cmd(Sock, "AUTH LOGIN")),
                    ?assertMatch("334 " ++ _, cmd(Sock, base64:encode_to_string("temp"))),
                    ?assertEqual("454 4.7.0 Try again later", cmd(Sock, base64:encode_to_string("pw")))
                end}
            end,
            fun(Sock) ->
                {"bad credentials still get 535 and a later AUTH can succeed", fun() ->
                    ?assertEqual("535 5.7.8 Authentication credentials invalid", auth_plain(Sock, "who", "pw")),
                    ?assertEqual("235 Authentication successful.", auth_plain(Sock, "good", "pw")),
                    ?assertEqual("250 refusals=1 authed=true", cmd(Sock, "XSTATE")),
                    ?assertMatch("250 " ++ _, cmd(Sock, "MAIL FROM:<a@example.com>"))
                end}
            end,
            fun(Sock) ->
                {"a malformed explicit reply falls back to 535 and keeps the callback state", fun() ->
                    Default = "535 Authentication failed.",
                    ?assertEqual(Default, auth_plain(Sock, "multiline", "pw")),
                    ?assertEqual(Default, auth_plain(Sock, "success-code", "pw")),
                    ?assertEqual(Default, auth_plain(Sock, "no-space", "pw")),
                    ?assertEqual(Default, auth_plain(Sock, "too-long", "pw")),
                    ?assertEqual(Default, auth_plain(Sock, "not-iodata", "pw")),
                    ?assertEqual("250 refusals=5 authed=false", cmd(Sock, "XSTATE"))
                end}
            end,
            fun(Sock) ->
                {"any other return keeps the default 535 and the previous state", fun() ->
                    ?assertEqual("535 Authentication failed.", auth_plain(Sock, "plain-error", "pw")),
                    ?assertEqual("250 refusals=0 authed=false", cmd(Sock, "XSTATE"))
                end}
            end
        ]}.

%% ---------------------------------------------------------------------------
%% Client helpers
%% ---------------------------------------------------------------------------

connect() ->
    {ok, Sock} = gen_tcp:connect("localhost", ?PORT, [list, {packet, line}, {active, false}]),
    "220 " ++ _ = line(Sock),
    ok = gen_tcp:send(Sock, "EHLO client.example.com\r\n"),
    ehlo_lines(Sock),
    Sock.

ehlo_lines(Sock) ->
    case line(Sock) of
        "250-" ++ _ -> ehlo_lines(Sock);
        "250 " ++ _ -> ok
    end.

auth_plain(Sock, User, Password) ->
    cmd(Sock, "AUTH PLAIN " ++ base64:encode_to_string(lists:flatten([0, User, 0, Password]))).

cmd(Sock, Line) ->
    ok = gen_tcp:send(Sock, [Line, "\r\n"]),
    line(Sock).

line(Sock) ->
    {ok, Line} = gen_tcp:recv(Sock, 0, 5000),
    string:chomp(Line).
