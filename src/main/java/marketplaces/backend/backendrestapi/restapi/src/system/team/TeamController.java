
package marketplaces.backend.backendrestapi.restapi.src.system.team;

import marketplaces.backend.backendrestapi.config.global.filtering.Filtering;

import org.springframework.data.domain.Page;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Optional;

@RestController
@RequestMapping("/sys/teams")
public class TeamController {

    private final TeamService teamService;
    private final TeamRepository teamRepository;

    public TeamController(
            TeamService teamService,
            TeamRepository teamRepository) {

        this.teamService = teamService;
        this.teamRepository = teamRepository;
    }

    // Get all teams with filtering and pagination
    @GetMapping
    public Page<Team> getTeams(
            @RequestHeader int size,
            @RequestHeader int page,
            @RequestHeader String text,
            @RequestHeader int status) {

        return teamService.find(
                new Filtering(size, page, text, status)
        );
    }

    // Get team by ID
    @GetMapping("/{id}")
    public ResponseEntity<Team> getTeam(@PathVariable String id) {

        Optional<Team> team = teamRepository.findById(id);

        return team.map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    // Insert a new team
    @PostMapping
    public ResponseEntity<Void> insert(@RequestBody Team team) {

        teamService.insert(team);

        return ResponseEntity.status(HttpStatus.CREATED).build();
    }

    // Update team
    @PutMapping
    public ResponseEntity<Void> update(@RequestBody Team team) {

        teamService.update(team);

        return ResponseEntity.ok().build();
    }

    // Delete team by ID
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable String id) {

        teamService.delete(id);

        return ResponseEntity.noContent().build();
    }
}
