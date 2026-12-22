%% Wire tests for the `proxy_protocol' option: a real client socket sends the
%% PROXY header a proxy would. This module is also the session callback module;
%% `XPEER' replies with the peer `init/4' got, and every `init/4' call is
%% reported to the test process. On a Ranch without `trusted_proxies' only the
%% refusal to start is tested; run `rebar3 as ranch_proxy eunit' for the rest.
-module(gen_smtp_proxy_protocol_test).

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
    handle_STARTTLS/1,
    code_change/3,
    terminate/2
]).

-define(LOOPBACK, [{{127, 0, 0, 0}, 8}]).
-define(TIMEOUT, 300).

%% ---------------------------------------------------------------------------
%% Session callbacks
%% ---------------------------------------------------------------------------

init(Hostname, _SessionCount, Peer, Test) ->
    Test ! {session, Peer},
    {ok, [Hostname, " ESMTP"], Peer}.

handle_HELO(_Hostname, State) -> {ok, State}.
handle_EHLO(_Hostname, Extensions, State) -> {ok, Extensions, State}.
handle_MAIL(_From, State) -> {ok, State}.
handle_MAIL_extension(_Extension, _State) -> error.
handle_RCPT(_To, State) -> {ok, State}.
handle_RCPT_extension(_Extension, _State) -> error.
handle_DATA(_From, _To, _Data, State) -> {ok, "1", State}.
handle_RSET(State) -> State.
handle_VRFY(_Address, State) -> {error, "252 VRFY disabled", State}.
handle_other(<<"XPEER">>, _Args, Peer) -> {["250 ", inet:ntoa(Peer)], Peer};
handle_other(_Verb, _Args, State) -> {"500 not recognized", State}.
handle_STARTTLS(State) -> State.
code_change(_OldVsn, State, _Extra) -> {ok, State}.
terminate(Reason, State) -> {ok, Reason, State}.

%% ---------------------------------------------------------------------------
%% Tests
%% ---------------------------------------------------------------------------

proxy_protocol_test_() ->
    _ = application:load(ranch),
    {ok, Vsn} = application:get_key(ranch, vsn),
    [Major, Minor | _] = [list_to_integer(Part) || Part <- string:tokens(Vsn, ".")],
    {setup, fun() -> {ok, _} = application:ensure_all_started(gen_smtp) end,
        case {Major, Minor} >= {2, 4} of
            true -> [starting() | headers()];
            false -> [fun too_old/0]
        end}.

too_old() ->
    Options = [{port, 0}, {proxy_protocol, #{trusted_proxies => ?LOOPBACK}}],
    ?assertEqual({error, {proxy_protocol, ranch_too_old}}, gen_smtp_server:start(?MODULE, ?MODULE, Options)),
    ?assertError({proxy_protocol, ranch_too_old}, gen_smtp_server:child_spec(?MODULE, ?MODULE, Options)).

starting() ->
    {"the server refuses to start without a usable trust list or timeout", fun() ->
        [
            begin
                Options = [{port, 0}, {proxy_protocol, Bad}],
                ?assertEqual(
                    {error, {bad_option, proxy_protocol}}, gen_smtp_server:start(?MODULE, ?MODULE, Options)
                ),
                ?assertError({bad_option, proxy_protocol}, gen_smtp_server:child_spec(?MODULE, ?MODULE, Options))
            end
         || Bad <- [
                true,
                #{},
                #{trusted_proxies => []},
                #{trusted_proxies => undefined},
                #{trusted_proxies => ?LOOPBACK, timeout => infinity},
                #{trusted_proxies => ?LOOPBACK, timeout => 0}
            ]
        ],
        %% Ranch checks the entries themselves.
        ?assertEqual(
            {error, {bad_option, trusted_proxies}},
            gen_smtp_server:start(?MODULE, ?MODULE, [
                {port, 0}, {proxy_protocol, #{trusted_proxies => ["127.0.0.1"]}}
            ])
        )
    end}.

headers() ->
    V4 = #{
        version => 2,
        command => proxy,
        transport_family => ipv4,
        transport_protocol => stream,
        src_address => {192, 0, 2, 7},
        src_port => 1,
        dest_address => {10, 0, 0, 1},
        dest_port => 587
    },
    V6 = V4#{
        transport_family => ipv6,
        src_address => {16#2001, 16#db8, 0, 0, 0, 0, 0, 7},
        dest_address => {0, 0, 0, 0, 0, 0, 0, 1}
    },
    Unix = V4#{transport_family => unix, src_address => <<"/a">>, dest_address => <<"/b">>},
    <<V2Start:20/binary, _/binary>> = V2 = v2(V4),
    Line = <<"PROXY TCP4 192.0.2.7 10.0.0.1 1 587\r\n">>,
    [
        accepted("version 2, IPv4", V2, {192, 0, 2, 7}),
        accepted("version 2, IPv6", v2(V6), {16#2001, 16#db8, 0, 0, 0, 0, 0, 7}),
        accepted("version 1, IPv4", Line, {192, 0, 2, 7}),
        accepted("version 1, IPv6", <<"PROXY TCP6 2001:db8::7 ::1 1 587\r\n">>, {16#2001, 16#db8, 0, 0, 0, 0, 0, 7}),
        refused("version 2 LOCAL", v2(#{version => 2, command => local})),
        refused("version 2, unix sockets", v2(Unix)),
        refused("version 2, a datagram client", v2(V4#{transport_protocol => dgram})),
        refused("version 1 UNKNOWN", <<"PROXY UNKNOWN\r\n">>),
        refused("no header", <<"EHLO client.example\r\n">>),
        refused("a malformed address", <<"PROXY TCP4 192.0.2.777 10.0.0.1 1 587\r\n">>),
        refused("an over-long version 1 line", ["PROXY UNKNOWN ", lists:duplicate(200, $x), "\r\n"]),
        refused("nothing sent", <<>>),
        refused("a version 2 header that stops half way", V2Start),
        refused("a version 2 header longer than what arrives", [
            binary:part(V2, 0, 14), <<16#ffff:16>>, binary:part(V2, 16, 12)
        ]),
        {"a header from an untrusted peer is refused", fun() ->
            with_server(#{proxy_protocol => trusting([{{192, 0, 2, 0}, 24}])}, fun(Port) ->
                assert_closed(connect(Port, V2))
            end)
        end},
        {"what follows the header is SMTP, a second header included", fun() ->
            with_server(#{proxy_protocol => trusting(?LOOPBACK)}, fun(Port) ->
                Sock = connect(Port, [V2, "PROXY TCP4 198.51.100.1 10.0.0.1 1 587\r\n"]),
                ?assertMatch("220 " ++ _, line(Sock)),
                ?assertEqual("500 not recognized", line(Sock)),
                ?assertEqual("250 192.0.2.7", cmd(Sock, "XPEER"))
            end)
        end},
        {"without the option the peer is the socket's and a header is bad SMTP", fun() ->
            with_server(#{}, fun(Port) ->
                Sock = connect(Port, Line),
                ?assertMatch("220 " ++ _, line(Sock)),
                ?assertEqual("500 not recognized", line(Sock)),
                ?assertEqual("250 127.0.0.1", cmd(Sock, "XPEER"))
            end)
        end}
    ].

accepted(Name, Header, Peer) ->
    {Name ++ ": its source is the peer", fun() ->
        with_server(#{proxy_protocol => trusting(?LOOPBACK)}, fun(Port) ->
            Sock = connect(Port, Header),
            ?assertMatch("220 " ++ _, line(Sock)),
            ?assertEqual("250 " ++ inet:ntoa(Peer), cmd(Sock, "XPEER")),
            receive
                {session, Got} -> ?assertEqual(Peer, Got)
            after 5000 -> error(no_session)
            end
        end)
    end}.

refused(Name, Header) ->
    {Name ++ ": closed without a session", fun() ->
        with_server(#{proxy_protocol => trusting(?LOOPBACK)}, fun(Port) -> assert_closed(connect(Port, Header)) end)
    end}.

%% ---------------------------------------------------------------------------
%% Helpers
%% ---------------------------------------------------------------------------

trusting(Proxies) -> #{trusted_proxies => Proxies, timeout => ?TIMEOUT}.

v2(Info) -> iolist_to_binary(ranch_proxy_header:header(Info)).

with_server(Extra, Fun) ->
    Options = [{domain, "localhost"}, {port, 0}, {sessionoptions, [{callbackoptions, self()}]}],
    {ok, _} = gen_smtp_server:start(?MODULE, ?MODULE, maps:to_list(Extra) ++ Options),
    try
        Fun(ranch:get_port(?MODULE))
    after
        gen_smtp_server:stop(?MODULE)
    end.

connect(Port, Data) ->
    {ok, Sock} = gen_tcp:connect({127, 0, 0, 1}, Port, [list, {packet, line}, {active, false}]),
    ok = gen_tcp:send(Sock, Data),
    Sock.

%% Closed with nothing sent (a FIN, or an RST when input was left unread), well
%% before the 5 s the default timeout would take, and `init/4' never ran.
assert_closed(Sock) ->
    ?assertMatch({error, Reason} when Reason =:= closed; Reason =:= econnreset, gen_tcp:recv(Sock, 0, 4000)),
    receive
        {session, Peer} -> error({session_started, Peer})
    after 0 -> ok
    end.

cmd(Sock, Line) ->
    ok = gen_tcp:send(Sock, [Line, "\r\n"]),
    line(Sock).

line(Sock) ->
    {ok, Line} = gen_tcp:recv(Sock, 0, 5000),
    string:chomp(Line).
